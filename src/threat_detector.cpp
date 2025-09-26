#include "common/threat_detector.h"
#include "system_monitor.h"
#include "config.h"
#include <fstream>
#include <iomanip>
#include <sstream>
#include <iostream>
#include <algorithm>
#include <vector>

// Constants
constexpr long MIN_CPU_FREQUENCY = 500;
constexpr long MAX_CPU_FREQUENCY = 6000;
constexpr long INTERRUPT_THRESHOLD = 1000;

// ThreatDetector Implementation
ThreatDetector::ThreatDetector(const Config& config, std::unique_ptr<SystemMonitor> monitor)
    : config_(config), monitor_(std::move(monitor)) {
    if (!monitor_) {
        monitor_ = std::make_unique<SystemMonitor>();
    }
    initializeDefaultChecks();
}

ThreatDetector::ThreatDetector(ThreatDetector&& other) noexcept
    : config_(other.config_), monitor_(std::move(other.monitor_)), checks_(std::move(other.checks_)) {}

ThreatDetector& ThreatDetector::operator=(ThreatDetector&& other) noexcept {
    if (this != &other) {
        monitor_ = std::move(other.monitor_);
        checks_ = std::move(other.checks_);
    }
    return *this;
}

void ThreatDetector::initializeDefaultChecks() {
    addCheck(std::make_unique<CPUTemperatureCheck>());
    addCheck(std::make_unique<CPUUsageCheck>());
    addCheck(std::make_unique<FrequencyAnomalyCheck>());
    addCheck(std::make_unique<ProcessAnomalyCheck>());
    addCheck(std::make_unique<MicrocodeStatusCheck>());
    addCheck(std::make_unique<MalwareSignatureCheck>()); // Add the new check
    if (config_.isVulnerabilityCheckingEnabled()) {
        addCheck(std::make_unique<MeltdownSpectreCheck>());
    }
}

void ThreatDetector::addCheck(std::unique_ptr<ThreatCheck> check) {
    checks_.push_back(std::move(check));
}

std::vector<ThreatReport> ThreatDetector::analyzeSystem() {
    std::vector<ThreatReport> reports;
    if (!monitor_->initialize()) {
        ThreatReport error_report;
        error_report.threat_name = "Monitoring Error";
        error_report.description = "Failed to initialize system monitoring";
        error_report.level = ThreatLevel::HIGH;
        error_report.confidence = 100.0;
        error_report.mitigation = "Check system permissions and /proc filesystem";
        reports.push_back(error_report);
        return reports;
    }

    for (const auto& check : checks_) {
        reports.push_back(check->execute(*monitor_, config_));
    }

    reports.erase(std::remove_if(reports.begin(), reports.end(),
        [](const ThreatReport& report) {
            return report.level == ThreatLevel::LOW;
        }), reports.end());

    return reports;
}

// CPUTemperatureCheck Implementation
ThreatReport ThreatDetector::CPUTemperatureCheck::execute(const SystemMonitor& monitor, const Config& config) {
    ThreatReport report;
    report.threat_name = getName();
    report.level = ThreatLevel::LOW;
    report.confidence = 0.0;
    double temperature = monitor.getCPUStats().temperature;
    if (temperature > config.getTempCriticalThreshold()) {
        report.level = ThreatLevel::CRITICAL;
        report.description = "CPU temperature is CRITICAL: " + std::to_string(temperature) + "°C";
    } else if (temperature > config.getTempWarningThreshold()) {
        report.level = ThreatLevel::HIGH;
        report.description = "CPU temperature is HIGH: " + std::to_string(temperature) + "°C";
    }
    if (report.level != ThreatLevel::LOW) {
        report.mitigation = "Check cooling system, reduce CPU load, clean dust from heatsinks";
    }
    return report;
}

// CPUUsageCheck Implementation
ThreatReport ThreatDetector::CPUUsageCheck::execute(const SystemMonitor& monitor, const Config& config) {
    ThreatReport report;
    report.threat_name = getName();
    report.level = ThreatLevel::LOW;
    report.confidence = 0.0;
    double usage = monitor.getCPUStats().usage_percent;
    if (usage > config.getCpuCriticalThreshold()) {
        report.level = ThreatLevel::CRITICAL;
        report.description = "CPU usage is CRITICAL: " + std::to_string(usage) + "%";
    } else if (usage > config.getCpuWarningThreshold()) {
        report.level = ThreatLevel::HIGH;
        report.description = "CPU usage is HIGH: " + std::to_string(usage) + "%";
    }
    if (report.level != ThreatLevel::LOW) {
        report.mitigation = "Identify and terminate resource-intensive processes, check for malware";
    }
    return report;
}

// FrequencyAnomalyCheck Implementation
ThreatReport ThreatDetector::FrequencyAnomalyCheck::execute(const SystemMonitor& monitor, [[maybe_unused]] const Config& config) {
    ThreatReport report;
    report.threat_name = getName();
    report.level = ThreatLevel::LOW;
    report.confidence = 0.0;
    long frequency = monitor.getCPUStats().frequency;
    if (frequency < MIN_CPU_FREQUENCY || frequency > MAX_CPU_FREQUENCY) {
        report.level = ThreatLevel::MEDIUM;
        report.confidence = 70.0;
        report.description = "Unusual CPU frequency detected: " + std::to_string(frequency) + " MHz";
        report.mitigation = "Check CPU governor settings, verify hardware stability";
    }
    return report;
}

// ProcessAnomalyCheck Implementation
ThreatReport ThreatDetector::ProcessAnomalyCheck::execute(const SystemMonitor& monitor, const Config& config) {
    ThreatReport report;
    report.threat_name = getName();
    report.level = ThreatLevel::LOW;
    report.confidence = 0.0;
    long total_processes = 0;
    for (const auto& pair : monitor.getCPUStats().process_counts) {
        total_processes += pair.second;
    }
    if (total_processes > config.getMaxProcesses()) {
        report.level = ThreatLevel::HIGH;
        report.description = "High number of running processes: " + std::to_string(total_processes);
        report.mitigation = "Investigate running processes, check for fork bombs or malware";
    }
    return report;
}

// MicrocodeStatusCheck Implementation
ThreatReport ThreatDetector::MicrocodeStatusCheck::execute([[maybe_unused]] const SystemMonitor& monitor, [[maybe_unused]] const Config& config) {
    ThreatReport report;
    report.threat_name = getName();
    report.level = ThreatLevel::LOW;
    report.confidence = 0.0;
    std::ifstream cpuinfo("/proc/cpuinfo");
    std::string line;
    bool microcode_updated = false;
    if (cpuinfo) {
        while (std::getline(cpuinfo, line)) {
            if (line.find("microcode") != std::string::npos) {
                microcode_updated = true;
                break;
            }
        }
    }
    if (!microcode_updated) {
        report.level = ThreatLevel::MEDIUM;
        report.confidence = 70.0;
        report.description = "CPU microcode may not be updated";
        report.mitigation = "Update system firmware and microcode for security patches";
    }
    return report;
}

// MeltdownSpectreCheck Implementation
ThreatReport ThreatDetector::MeltdownSpectreCheck::execute([[maybe_unused]] const SystemMonitor& monitor, [[maybe_unused]] const Config& config) {
    ThreatReport report;
    report.threat_name = getName();
    report.level = ThreatLevel::LOW;
    report.confidence = 0.0;

    const std::string vulnerabilities_path = "/sys/devices/system/cpu/vulnerabilities/";
    std::vector<std::string> vulnerabilities_to_check = {
        "meltdown", "spectre_v1", "spectre_v2", "spec_store_bypass", "l1tf", "mds"
    };

    for (const auto& vuln : vulnerabilities_to_check) {
        std::ifstream vuln_file(vulnerabilities_path + vuln);
        std::string line;
        if (std::getline(vuln_file, line)) {
            if (line.find("Vulnerable") != std::string::npos || line.find("Mitigation: Off") != std::string::npos) {
                report.level = ThreatLevel::HIGH;
                report.confidence = 95.0;
                report.description += "Vulnerable to " + vuln + ": " + line + "; ";
            }
        }
    }

    if (report.level == ThreatLevel::HIGH) {
        report.mitigation = "Update kernel, microcode, and enable all CPU vulnerability mitigations.";
    }

    return report;
}

// MalwareSignatureCheck Implementation
ThreatReport ThreatDetector::MalwareSignatureCheck::execute(const SystemMonitor& monitor, const Config& config) {
    ThreatReport report;
    report.threat_name = getName();
    report.level = ThreatLevel::LOW;
    report.confidence = 0.0;

    const auto& signatures = config.getMalwareSignatures();
    const auto& processes = monitor.getCPUStats().process_counts;

    for (const auto& process_pair : processes) {
        const std::string& process_name = process_pair.first;
        for (const auto& signature : signatures) {
            if (process_name.find(signature) != std::string::npos) {
                report.level = ThreatLevel::CRITICAL;
                report.confidence = 98.0;
                report.description = "Malicious process detected: '" + process_name + "' matches signature '" + signature + "'.";
                report.mitigation = "Immediately terminate the process and conduct a full system scan. Investigate the source of the executable.";
                return report; // Return immediately on first find
            }
        }
    }

    return report;
}
