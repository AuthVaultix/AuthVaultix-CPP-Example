#pragma once
#include <iostream>
#include <string>
#include <vector>
#include <winsock2.h>
#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <ntstatus.h>
#include <nlohmann/json.hpp>
#include <fstream>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "ws2_32.lib")

using json = nlohmann::json;

namespace AuthVaultix {

    enum class RiskLevel {
        Low = 0,
        Medium = 1,
        High = 2,
        Critical = 3
    };

    struct Subscription {
        std::string name;
        std::string key;
        std::string expiry;
        long long timeleft;
    };

    struct UserInfo {
        std::string username;
        std::string ip;
        std::string hwid;
        std::string createdate;
        std::string lastlogin;
        std::vector<Subscription> subscriptions;
    };

    struct ChatMessage {
        std::string author;
        std::string role;
        std::string message;
        long long timestamp;
    };

    struct OnlineUser {
        std::string credential;
    };

    class AuthVaultixClient {
    public:
        AuthVaultixClient(std::string name, std::string ownerid, std::string secret, std::string version, std::string tokenPath = "");

        bool init();
        bool login(std::string username, std::string password);
        bool register_user(std::string username, std::string password, std::string key, std::string email = "");
        bool license_login(std::string key);
        bool check();
        bool upgrade(std::string username, std::string key);
        bool web_login();
        void button(std::string buttonName);

        bool log(std::string message);
        bool report_tampering(std::string reason, RiskLevel risk = RiskLevel::High);
        bool ban(std::string reason);
        void logout();

        std::string get_global_var(std::string varid);
        bool set_var(std::string varid, std::string value);
        std::string get_var (std::string varid);

        bool download_file(std::string fileid, std::vector<unsigned char>& output);

        bool chat_send(std::string message, std::string channel);
        std::vector<ChatMessage> chat_fetch(std::string channel);

        std::vector<OnlineUser> fetch_online();

        bool check_blacklist();
        bool forgot_password(std::string username, std::string email);

        // Feature permission check
        bool check_feature_permission(std::string feature);

        // Heartbeat controls
        bool send_heartbeat();
        void start_heartbeat(int interval_seconds = 30);
        void stop_heartbeat();

        // Properties
        UserInfo user_data;
        std::string response_message;
        bool is_initialized = false;
        std::string session_token;
        std::vector<std::string> user_permissions;

    private:
        std::string app_name;
        std::string owner_id;
        std::string secret;
        std::string version;
        std::string token_path;
        std::string session_id;
        std::string enc_key;

        HANDLE heartbeat_thread = NULL;
        bool heartbeat_running = false;
        static DWORD WINAPI HeartbeatThreadProc(LPVOID lpParam);

        void check_session(const json& j);
        void error(std::string msg);
    };
}
