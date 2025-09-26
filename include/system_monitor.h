#ifndef SYSTEM_MONITOR_H
#define SYSTEM_MONITOR_H

#include "common/common.h"
#include <string>
#include <vector>
#include <map>

/**
 * @class SystemMonitor
 * @brief Collects and provides system metrics.
 *
 * This class is responsible for reading various system files from the /proc and /sys
 * filesystems to gather information about CPU usage, temperature, processes, and more.
 */
class SystemMonitor {
public:
    /**
     * @brief Constructs a SystemMonitor object.
     */
    SystemMonitor();

    /**
     * @brief Initializes the monitor by reading basic CPU information.
     * @return True if initialization is successful, false otherwise.
     */
    bool initialize();

    /**
     * @brief Gathers all relevant CPU statistics.
     * @return A CPUStats object containing the collected data.
     */
    CPUStats getCPUStats() const;

    /**
     * @brief Gets the CPU model name.
     * @return A string containing the CPU model name.
     */
    std::string getCPUInfo() const;

    /**
     * @brief Gets general system information.
     * @return A map of system information key-value pairs.
     */
    std::map<std::string, std::string> getSystemInfo() const;

    /**
     * @brief Gets the count of running processes, grouped by name.
     * @return A map where keys are process names and values are their counts.
     */
    std::map<std::string, long> getProcessCounts() const;
    
private:
    std::string cpu_model_; ///< The CPU model name.
    int core_count_;      ///< The number of CPU cores.
    
    double readCPUTemperature() const;
    double calculateCPUUsage(const std::vector<std::string>& stat_lines) const;
    long getCPUFrequency() const;
    long getContextSwitches(const std::vector<std::string>& stat_lines) const;
    long getInterrupts(const std::vector<std::string>& stat_lines) const;
    std::vector<double> getCoreUsages(const std::vector<std::string>& stat_lines) const;
public:
    std::string readFile(const std::string& path) const;
};

#endif