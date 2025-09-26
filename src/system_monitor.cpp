#include "system_monitor.h"
#include "common/common.h"
#include <algorithm>
#include <vector>
#include <fstream>
#include <sstream>
#include <iostream>
#include <dirent.h>
#include <unistd.h>
#include <sys/sysinfo.h>
#include <filesystem>

namespace fs = std::filesystem;

SystemMonitor::SystemMonitor() : core_count_(0) {}

bool SystemMonitor::initialize() {
    std::ifstream cpuinfo("/proc/cpuinfo");
    if (!cpuinfo) {
        return false;
    }

    std::string line;
    int cores = 0;
    
    while (std::getline(cpuinfo, line)) {
        if (line.find("model name") != std::string::npos) {
            cpu_model_ = line.substr(line.find(":") + 2);
        }
        if (line.find("processor") != std::string::npos) {
            cores++;
        }
    }
    core_count_ = cores;
    
    return core_count_ > 0;
}

CPUStats SystemMonitor::getCPUStats() const {
    CPUStats stats;
    
    std::ifstream stat_file("/proc/stat");
    if (!stat_file) {
        return stats;
    }

    std::string line;
    std::vector<std::string> stat_lines;
    while (std::getline(stat_file, line)) {
        stat_lines.push_back(line);
    }

    stats.usage_percent = calculateCPUUsage(stat_lines);
    stats.temperature = readCPUTemperature();
    stats.frequency = getCPUFrequency();
    stats.context_switches = getContextSwitches(stat_lines);
    stats.interrupts = getInterrupts(stat_lines);
    stats.core_usages = getCoreUsages(stat_lines);
    stats.process_counts = getProcessCounts();
    
    return stats;
}

double SystemMonitor::calculateCPUUsage(const std::vector<std::string>& stat_lines) const {
    if (stat_lines.empty()) return 0.0;

    static unsigned long long last_total = 0, last_idle = 0;
    
    std::istringstream iss(stat_lines[0]);
    std::string cpu;
    unsigned long long user, nice, system, idle, iowait, irq, softirq, steal;
    
    iss >> cpu >> user >> nice >> system >> idle >> iowait >> irq >> softirq >> steal;
    
    unsigned long long current_total = user + nice + system + idle + iowait + irq + softirq + steal;
    unsigned long long total_diff = current_total - last_total;
    unsigned long long idle_diff = idle - last_idle;
    
    last_total = current_total;
    last_idle = idle;
    
    if (total_diff == 0) return 0.0;
    
    return 100.0 * (total_diff - idle_diff) / total_diff;
}

double SystemMonitor::readCPUTemperature() const {
    // Try different temperature file paths
    const std::vector<std::string> paths = {
        "/sys/class/thermal/thermal_zone0/temp",
        "/sys/class/hwmon/hwmon0/temp1_input",
        "/sys/class/hwmon/hwmon1/temp1_input"
    };

    for (const auto& path : paths) {
        if (fs::exists(path)) {
            std::ifstream temp_file(path);
            if (temp_file) {
                double temp;
                temp_file >> temp;
                return temp / 1000.0; // Convert to Celsius
            }
        }
    }

    // Fallback for paths with wildcards
    try {
        for (const auto& entry : fs::recursive_directory_iterator("/sys/devices/platform/coretemp.0/hwmon")) {
            if (entry.path().filename() == "temp1_input") {
                std::ifstream temp_file(entry.path());
                if (temp_file) {
                    double temp;
                    temp_file >> temp;
                    return temp / 1000.0;
                }
            }
        }
    } catch (const fs::filesystem_error& e) {
        // Ignore errors if the directory doesn't exist
    }

    std::cerr << "Warning: Could not read CPU temperature." << std::endl;
    return 0.0;
}

long SystemMonitor::getCPUFrequency() const {
    std::ifstream freq_file("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq");
    if (freq_file) {
        long freq;
        freq_file >> freq;
        return freq / 1000; // Convert to MHz
    }
    return 0;
}

long SystemMonitor::getContextSwitches(const std::vector<std::string>& stat_lines) const {
    for (const auto& line : stat_lines) {
        if (line.rfind("ctxt", 0) == 0) {
            std::istringstream iss(line);
            std::string key;
            long value;
            iss >> key >> value;
            return value;
        }
    }
    return 0;
}

long SystemMonitor::getInterrupts(const std::vector<std::string>& stat_lines) const {
    for (const auto& line : stat_lines) {
        if (line.rfind("intr", 0) == 0) {
            std::istringstream iss(line);
            std::string key;
            long value;
            iss >> key >> value;
            return value;
        }
    }
    return 0;
}

std::vector<double> SystemMonitor::getCoreUsages(const std::vector<std::string>& stat_lines) const {
    std::vector<double> usages;
    
    for (const auto& line : stat_lines) {
        if (line.rfind("cpu", 0) == 0 && line.find("cpu ") != 0) {
            std::istringstream iss(line);
            std::string cpu;
            unsigned long long user, nice, system, idle, iowait, irq, softirq, steal;
            
            iss >> cpu >> user >> nice >> system >> idle >> iowait >> irq >> softirq >> steal;
            
            unsigned long long total = user + nice + system + idle + iowait + irq + softirq + steal;
            if (total > 0) {
                usages.push_back(100.0 * (user + nice + system) / total);
            } else {
                usages.push_back(0.0);
            }
        }
    }
    
    return usages;
}

std::map<std::string, long> SystemMonitor::getProcessCounts() const {
    std::map<std::string, long> counts;
    
    if (!fs::exists("/proc")) {
        return counts;
    }

    for (const auto& entry : fs::directory_iterator("/proc")) {
        if (entry.is_directory()) {
            std::string name = entry.path().filename().string();
            if (std::all_of(name.begin(), name.end(), ::isdigit)) {
                std::string cmdline_path = entry.path() / "comm";
                std::ifstream cmdline(cmdline_path);
                if (cmdline) {
                    std::string process_name;
                    std::getline(cmdline, process_name);
                    counts[process_name]++;
                }
            }
        }
    }
    
    return counts;
}
std::string SystemMonitor::getCPUInfo() const {
    return cpu_model_;
}

std::map<std::string, std::string> SystemMonitor::getSystemInfo() const {
    std::map<std::string, std::string> info;
    struct sysinfo sys_info;
    if (sysinfo(&sys_info) == 0) {
        info["Uptime"] = std::to_string(sys_info.uptime) + "s";
        info["Total RAM"] = std::to_string(sys_info.totalram / (1024 * 1024)) + " MB";
        info["Free RAM"] = std::to_string(sys_info.freeram / (1024 * 1024)) + " MB";
    }

    std::ifstream os_release("/etc/os-release");
    if (os_release) {
        std::string line;
        while (std::getline(os_release, line)) {
            if (line.find("PRETTY_NAME=") != std::string::npos) {
                info["OS"] = line.substr(line.find("=") + 2, line.length() - (line.find("=") + 3));
            }
        }
    }

    std::ifstream version("/proc/version");
    if (version) {
        std::string kernel_version;
        std::getline(version, kernel_version);
        info["Kernel"] = kernel_version;
    }

    return info;
}

std::string SystemMonitor::readFile(const std::string& path) const {
    std::ifstream file(path);
    if (!file) {
        return "";
    }
    std::string content((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    return content;
}