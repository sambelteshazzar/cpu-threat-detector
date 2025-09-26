#include "config.h"
#include <fstream>
#include <iostream>
#include "json.hpp"

using json = nlohmann::json;

Config::Config(const std::string& config_path)
{
    loadDefaults();
    std::ifstream file(config_path);
    if (file.is_open()) {
        try {
            file >> settings_;
        } catch (json::parse_error& e) {
            std::cerr << "Error parsing config file: " << e.what() << std::endl;
            // Stick with defaults
        }
    }
    loadMalwareSignatures("malware_signatures.txt");
}

void Config::loadDefaults() {
    settings_["cpu_temp_threshold"] = 85;
    settings_["cpu_usage_threshold"] = 90;
    settings_["process_anomaly_threshold"] = 50;
    settings_["enable_spectre_meltdown_check"] = true;
    settings_["max_processes"] = 400;
    settings_["log_file"] = "/var/log/cpu_threat_detector.log";
}

void Config::loadMalwareSignatures(const std::string& path) {
    std::ifstream file(path);
    if (!file.is_open()) {
        std::cerr << "Warning: Could not open malware signatures file: " << path << std::endl;
        return;
    }
    std::string line;
    while (std::getline(file, line)) {
        // Trim whitespace from the beginning
        line.erase(line.begin(), std::find_if(line.begin(), line.end(), [](unsigned char ch) {
            return !std::isspace(ch);
        }));
        // Trim whitespace from the end
        line.erase(std::find_if(line.rbegin(), line.rend(), [](unsigned char ch) {
            return !std::isspace(ch);
        }).base(), line.end());

        if (!line.empty() && line[0] != '#') {
            malware_signatures_.push_back(line);
        }
    }
}

double Config::getTempWarningThreshold() const {
    return settings_.value("cpu_temp_threshold", 80.0) - 10.0; // Example logic
}

double Config::getTempCriticalThreshold() const {
    return settings_.value("cpu_temp_threshold", 85.0);
}

double Config::getCpuWarningThreshold() const {
    return settings_.value("cpu_usage_threshold", 90.0) - 10.0; // Example logic
}

double Config::getCpuCriticalThreshold() const {
    return settings_.value("cpu_usage_threshold", 90.0);
}

long Config::getMaxProcesses() const {
    return settings_.value("max_processes", 400);
}

bool Config::isVulnerabilityCheckingEnabled() const {
    return settings_.value("enable_spectre_meltdown_check", true);
}

const std::vector<std::string>& Config::getMalwareSignatures() const {
    return malware_signatures_;
}