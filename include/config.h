#ifndef CONFIG_H
#define CONFIG_H

#include <string>
#include <vector>
#include "json.hpp"

using json = nlohmann::json;

class Config {
public:
    Config(const std::string& config_path = "config.json");

    double getTempWarningThreshold() const;
    double getTempCriticalThreshold() const;
    double getCpuWarningThreshold() const;
    double getCpuCriticalThreshold() const;
    long getMaxProcesses() const;
    bool isVulnerabilityCheckingEnabled() const;
    const std::vector<std::string>& getMalwareSignatures() const;

private:
    void loadDefaults();
    void loadMalwareSignatures(const std::string& path);

    json settings_;
    std::vector<std::string> malware_signatures_;
};

#endif // CONFIG_H