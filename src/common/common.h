#ifndef COMMON_H
#define COMMON_H

#include <string>
#include <vector>
#include <map>
#include <chrono>

enum class ThreatLevel {
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL
};

struct ThreatReport {
    std::string threat_name;
    std::string description;
    ThreatLevel level;
    double confidence;
    std::string mitigation;
    std::chrono::system_clock::time_point timestamp;
};

struct CPUStats {
    double usage_percent;
    double temperature;
    long frequency;
    long context_switches;
    long interrupts;
    std::vector<double> core_usages;
    std::map<std::string, long> process_counts;
};

#endif