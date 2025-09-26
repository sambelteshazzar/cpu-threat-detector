#ifndef THREAT_DETECTOR_H
#define THREAT_DETECTOR_H

#include <vector>
#include <memory>
#include <map>
#include <string>
#include "common.h"

// Forward declarations to reduce header dependencies
class Config;
class SystemMonitor;

/**
 * @class ThreatDetector
 * @brief Analyzes system metrics to detect potential security threats.
 *
 * This class coordinates various checks for CPU temperature, usage, process anomalies,
 * and known vulnerabilities like Spectre and Meltdown. It is designed to be extensible,
 * allowing new checks to be added with minimal changes to the existing code.
 */
class ThreatDetector {
public:
    /**
     * @brief A nested class representing a single threat check.
     *
     * This class encapsulates the logic for a specific threat check, promoting separation
     * of concerns and making the system more modular.
     */
    class ThreatCheck {
    public:
        virtual ~ThreatCheck() = default;
        
        /**
         * @brief Executes the threat check.
         * @param monitor The system monitor to gather metrics from.
         * @param config The configuration settings.
         * @return A ThreatReport with the check results.
         */
        virtual ThreatReport execute(const SystemMonitor& monitor, const Config& config) = 0;
        
        /**
         * @brief Gets the name of the check for logging and reporting.
         * @return A string identifier for the check.
         */
        virtual std::string getName() const = 0;
    };

    // Concrete threat check implementations as nested classes
    class CPUTemperatureCheck : public ThreatCheck {
    public:
        ThreatReport execute(const SystemMonitor& monitor, const Config& config) override;
        std::string getName() const override { return "CPU Temperature Check"; }
    };

    class CPUUsageCheck : public ThreatCheck {
    public:
        ThreatReport execute(const SystemMonitor& monitor, const Config& config) override;
        std::string getName() const override { return "CPU Usage Check"; }
    };

    class FrequencyAnomalyCheck : public ThreatCheck {
    public:
        ThreatReport execute(const SystemMonitor& monitor, const Config& config) override;
        std::string getName() const override { return "Frequency Anomaly Check"; }
    };

    class ProcessAnomalyCheck : public ThreatCheck {
    public:
        ThreatReport execute(const SystemMonitor& monitor, const Config& config) override;
        std::string getName() const override { return "Process Anomaly Check"; }
    };

    class MicrocodeStatusCheck : public ThreatCheck {
    public:
        ThreatReport execute(const SystemMonitor& monitor, const Config& config) override;
        std::string getName() const override { return "Microcode Status Check"; }
    };

    class MeltdownSpectreCheck : public ThreatCheck {
    public:
        ThreatReport execute(const SystemMonitor& monitor, const Config& config) override;
        std::string getName() const override { return "Meltdown/Spectre Check"; }
    };

    class MalwareSignatureCheck : public ThreatCheck {
    public:
        ThreatReport execute(const SystemMonitor& monitor, const Config& config) override;
        std::string getName() const override { return "Malware Signature Check"; }
    };

    /**
     * @brief Constructs a ThreatDetector with a reference to the configuration.
     * @param config A const reference to the application's configuration settings.
     * @param monitor A unique pointer to a SystemMonitor instance for gathering metrics.
     */
    explicit ThreatDetector(const Config& config, std::unique_ptr<SystemMonitor> monitor = nullptr);

    // Rule of Five: Add move constructor and move assignment operator
    ThreatDetector(ThreatDetector&& other) noexcept;
    ThreatDetector& operator=(ThreatDetector&& other) noexcept;
    
    // Delete copy operations to prevent slicing and maintain unique_ptr semantics
    ThreatDetector(const ThreatDetector&) = delete;
    ThreatDetector& operator=(const ThreatDetector&) = delete;
    
    virtual ~ThreatDetector() = default;

    /**
     * @brief Analyzes the system for threats and returns a vector of reports.
     * @return A vector of ThreatReport objects detailing any detected threats.
     */
    std::vector<ThreatReport> analyzeSystem();

    /**
     * @brief Adds a custom threat check to the detector.
     * @param check A unique pointer to a ThreatCheck implementation.
     */
    void addCheck(std::unique_ptr<ThreatCheck> check);

private:
    // Private member functions for individual checks (kept for backward compatibility)
    ThreatReport checkCPUTemperature(double temperature);
    ThreatReport checkCPUUsage(double usage);
    ThreatReport checkFrequencyAnomaly(long frequency);
    ThreatReport checkProcessAnomalies(const std::map<std::string, long>& processes);
    ThreatReport checkKernelThreads();
    ThreatReport checkSuspiciousProcesses(SystemMonitor& monitor);
    ThreatReport checkMicrocodeStatus();
    ThreatReport checkMeltdownSpectre();

    /**
     * @brief Initializes the default threat checks.
     */
    void initializeDefaultChecks();

    const Config& config_; ///< Reference to the application configuration.
    std::unique_ptr<SystemMonitor> monitor_; ///< Pointer to the system monitor.
    std::vector<std::unique_ptr<ThreatCheck>> checks_; ///< A list of threat checks to be executed.
};

#endif // THREAT_DETECTOR_H