#include "AuthVaultix.hpp"
#include "skCrypt.h"
#include "lazy_importer.hpp"
#include <iostream>
#include <thread>
#include <chrono>
#pragma comment(lib, "Rpcrt4.lib")
#pragma comment(lib, "Crypt32.lib")
using namespace AuthVaultix;

int main() {

    LI_FN(SetConsoleTitleA)(skCrypt("AuthVaultix SDK Example").decrypt().c_str());

    // copy and paste from https://authvaultix.com/win/app/ and replace these string variables
    // Please watch tutorial HERE https://www.youtube.com/watch?v=0rCVaszXg5k
    auto name = skCrypt("app_name"); // App name
    auto ownerid = skCrypt("app_ownerid"); // Account ID
    auto secret = skCrypt("app_secret"); // Application secret
    auto version = skCrypt("1.0"); // Application version. 

    AuthVaultixClient client(
        name.decrypt(),
        ownerid.decrypt(),
        secret.decrypt(),
        version.decrypt()
      //  "Your_Path_Here" // token path here
    );


    std::cout << "[+] Initializing SDK...\n\n";

    if (!client.init()) {
        std::cout << "[-] Initialization Error: " << client.response_message << std::endl;
        LI_FN(system)("pause");
        return 1;
    }

    std::cout << "1. Login\n2. Register\n3. License Only\n4. Upgrade\n5. Forgot Password\nChoose option: ";
    int opt;
    std::cin >> opt;

    bool success = false;
    if (opt == 1) {
        std::string user, pass;
        std::cout << "Username: "; std::cin >> user;
        std::cout << "Password: "; std::cin >> pass;
        success = client.login(user, pass);
    }
    else if (opt == 2) {
        std::string user, pass, key;
        std::cout << "Username: "; std::cin >> user;
        std::cout << "Password: "; std::cin >> pass;
        std::cout << "License Key: "; std::cin >> key;
        success = client.register_user(user, pass, key);
    }
    else if (opt == 3) {
        std::string key;
        std::cout << "License Key: "; std::cin >> key;
        success = client.license_login(key);
    }
    else if (opt == 4) {
        std::string user, key;
        std::cout << "Username: "; std::cin >> user;
        std::cout << "License Key: "; std::cin >> key;
        success = client.upgrade(user, key);
        if (success) {
            std::cout << "[+] Upgrade Successful! Please restart the app." << std::endl;
            LI_FN(system)("pause");
            return 0;
        }
    }
    else if (opt == 5) {
        std::string user, email;
        std::cout << "Username: "; std::cin >> user;
        std::cout << "Email: "; std::cin >> email;
        success = client.forgot_password(user, email);
        if (success) {
            std::cout << "[+] Reset Request Sent! Check your email." << std::endl;
        } else {
            std::cout << "[-] Error: " << client.response_message << std::endl;
        }
        LI_FN(system)("pause");
        return 0;
    }

    if (!success) {
        std::cout << "[-] Authentication Failed: " << client.response_message << std::endl;
        LI_FN(system)("pause");
        return 1;
    }

    std::cout << "\n[+] Welcome, " << client.user_data.username << "!\n";
    std::cout << "[+] Subscription: " 
              << (client.user_data.subscriptions.empty() ? "None" : client.user_data.subscriptions[0].name) 
              << std::endl;

    std::cout << "\n====== USER DATA ======\n";
    std::cout << "Username: " << client.user_data.username << std::endl;
    std::cout << "IP: " << client.user_data.ip << std::endl;
    std::cout << "HWID: " << client.user_data.hwid << std::endl;
    std::cout << "Create Date: " << client.user_data.createdate << std::endl;
    std::cout << "Last Login: " << client.user_data.lastlogin << std::endl;

    std::cout << "\n====== FEATURE PERMISSIONS ======\n";
    
    // 1. VIP Feature check
    if (client.check_feature_permission("VIP")) {
        std::cout << "[+] [VIP FEATURE] Access Granted! VIP menu loaded.\n";
        // write here you own scrit
    } else {
        std::cout << "[-] [VIP FEATURE] Access Denied! Please buy VIP package.\n";
    }

    // 2. premium Feature check
    if (client.check_feature_permission("premium")) {
        std::cout << "[+] [premium] Activated successfully!\n";
        // write here you own scrit
    } else {
        std::cout << "[-] [premium] Locked! Upgrade required.\n";
    }



    if (!client.user_data.subscriptions.empty()) {
        std::cout << "\n====== SUBSCRIPTIONS ======\n";
        for (const auto& sub : client.user_data.subscriptions) {
            std::cout << "Name: " << sub.name << std::endl;
            std::cout << "Key: " << sub.key << std::endl;
            std::cout << "Expiry: " << sub.expiry << std::endl;
            
            long long tl = sub.timeleft;
            long long days = tl / 86400;
            long long hours = (tl % 86400) / 3600;
            long long mins = (tl % 3600) / 60;
            std::cout << "Time Left: " << days << "d " << hours << "h " << mins << "m" << std::endl;
            std::cout << "----------------------\n";
        }
    }

    std::cout << "\nApplication running... (press any key to logout)" << std::endl;
    LI_FN(system)("pause");

    client.logout();
    return 0;
}
