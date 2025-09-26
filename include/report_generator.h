#ifndef REPORT_GENERATOR_H
#define REPORT_GENERATOR_H

// System includes
#include <iosfwd>     // Forward declaration instead of full <fstream>
#include <string>
#include <vector>
#include <memory>     // For smart pointers
#include <mutex>      // For thread safety

// Project includes
#include "common/common.h"

/**
 * @class ReportGenerator
 * @brief Thread-safe report generator for detected security threats.
 *
 * This class provides methods to generate formatted reports for both console output
 * and file output with proper error handling and resource management.
 * 
 * @note This class is designed to be thread-safe for concurrent report generation.
 */
class ReportGenerator {
public:
    /**
     * @brief Default constructor.
     * @note Initializes thread-safe report generator instance.
     */
    ReportGenerator() = default;
    
    /**
     * @brief Destructor.
     * @note Ensures proper cleanup of any active file operations.
     */
    ~ReportGenerator() = default;
    
    // Make class non-copyable but movable for better resource management
    ReportGenerator(const ReportGenerator&) = delete;
    ReportGenerator& operator=(const ReportGenerator&) = delete;
    ReportGenerator(ReportGenerator&&) = default;
    ReportGenerator& operator=(ReportGenerator&&) = default;

    /**
     * @brief Generates a color-coded report for the console.
     * @param reports A vector of ThreatReport objects to include in the report.
     * @throws std::runtime_error if console output fails.
     * @note Thread-safe method that can be called concurrently.
     */
    void generateConsoleReport(const std::vector<ThreatReport>& reports);

    /**
     * @brief Generates a report and saves it to a file atomically.
     * @param reports A vector of ThreatReport objects to include in the report.
     * @param filename The name of the file to save the report to.
     * @return true if file was written successfully, false otherwise.
     * @throws std::runtime_error if file operations fail critically.
     * @throws std::invalid_argument if filename is invalid or unsafe.
     * @note Uses atomic file operations to prevent partial writes.
     * @note Thread-safe: multiple threads can call this method concurrently.
     */
    bool generateFileReport(const std::vector<ThreatReport>& reports,
                           const std::string& filename);

    /**
     * @brief Converts a ThreatLevel enum to a human-readable string.
     * @param level The ThreatLevel to convert.
     * @return A string representation of the threat level.
     * @note Static function that doesn't require class instance.
     */
    static std::string threatLevelToString(ThreatLevel level) noexcept;
    
    /**
     * @brief Validates if a filename is safe and writable.
     * @param filename The filename to validate.
     * @return true if filename is valid and safe to write to.
     * @note Prevents path traversal and validates file extensions.
     */
    static bool isValidFilename(const std::string& filename) noexcept;
    
    /**
     * @brief Gets the current timestamp as formatted string.
     * @return ISO 8601 formatted timestamp string.
     * @note Useful for adding timestamps to reports.
     */
    static std::string getCurrentTimestamp() noexcept;

private:
    // Mutable mutex for thread-safe operations
    mutable std::mutex report_mutex_;
    /**
     * @brief Prints colored text to the console with error handling.
     * @param text The text to print.
     * @param color_code The ANSI color code to use.
     * @return true if printing succeeded, false otherwise.
     * @note Uses RAII for proper resource management.
     */
    bool printColored(const std::string& text, const std::string& color_code) const noexcept;
    
    /**
     * @brief Formats a single threat report for output.
     * @param report The threat report to format.
     * @return Formatted string representation of the report.
     * @note Provides consistent formatting across console and file output.
     */
    std::string formatThreatReport(const ThreatReport& report) const;
    
    /**
     * @brief Gets the appropriate color code for a threat level.
     * @param level The threat level.
     * @return ANSI color code string.
     * @note Provides consistent color coding across the application.
     */
    static const char* getColorForThreatLevel(ThreatLevel level) noexcept;
    
    /**
     * @brief Validates file write permissions for given path.
     * @param filepath The file path to validate.
     * @return true if path is writable, false otherwise.
     * @note Helper method for enhanced error prevention.
     */
    static bool isPathWritable(const std::string& filepath) noexcept;
    
    // Constants for report formatting
    static constexpr const char* REPORT_HEADER = "=== SECURITY THREAT REPORT ===";
    static constexpr const char* REPORT_SEPARATOR = "----------------------------------------";
    static constexpr size_t MAX_FILENAME_LENGTH = 255;
    static constexpr size_t MAX_REPORT_SIZE = 1024 * 1024; // 1MB limit
};

//==============================================================================
// End of ReportGenerator class declaration
//==============================================================================

#endif // REPORT_GENERATOR_H

/**
 * @file report_generator.h
 * @brief Header file for the ReportGenerator class - Security threat reporting system
 * @version 1.2
 * @date 2024
 * @note This file is part of the CPU Threat Detection System
 *
 * Key Features:
 * - Thread-safe report generation
 * - Atomic file operations
 * - Color-coded console output
 * - Comprehensive error handling
 * - Input validation and sanitization
 *
 * Usage Example:
 * @code
 * ReportGenerator generator;
 * std::vector<ThreatReport> threats = {...};
 * generator.generateConsoleReport(threats);
 * generator.generateFileReport(threats, "security_report.txt");
 * @endcode
 */