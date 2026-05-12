#include "client.h"
#include <iostream>
int main()
{
    try
    {
        // Read host + port from file
        std::string host;
        std::uint16_t port = 0;
        if (!read_server_info(host, port))
        {
            return 1;
        }

        while (true)
        {
            print_menu();
            std::string choice_str;
            if (!std::getline(std::cin, choice_str))
                break;
            int choice = 0;
            try
            {
                choice = std::stoi(choice_str);
            }
            catch (const std::invalid_argument &)
            {
                std::cerr << "Invalid input, please enter a number.\n";
                continue;
            }
            catch (const std::out_of_range &)
            {
                std::cerr << "Number out of range, please try again.\n";
                return 1;
            }

            switch (choice)
            {
            case 0:
                std::cout << "Exiting client...\n";
                return 0;
            case 110:
                do_register(host, port);
                break;
            case 120:
                std::cout << "\n";
                do_request_client_list(host, port, false);
                break;
            case 130:
                std::cout << "\n";
                do_request_public_key(host, port);
                break;
            case 140:
                std::cout << "\n";
                do_pull_messages(host, port);
                break;
            case 150:
                std::cout << "\n";
                handle_send_text_message(host, port);
                break;
            case 151:
                std::cout << "Request for a symmetric key\n";
                handle_request_for_symmetric_key(host, port);
                break;
            case 152:
                std::cout << "\n";
                handle_send_symmetric_key(host, port); // Without force target will ask user for ClientID target
                break;
            case 153:
                std::cout << "\n";
                handle_send_file(host, port);
                break;
            default:
                std::cout << "Unknown option. please try again.\n";
                break;
            }
        }
    }

    catch (const std::exception &e)
    {
        std::cerr << "Exception: " << e.what() << "\n";
        return 1;
    }
}