#include "report_generator.h"
#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <algorithm>
#include <cctype>
#include <iomanip>
#include <sstream>
#include <chrono>
#include <stdexcept>
#include <filesystem>

namespace fs = std::filesystem;

// ANSI color codes
const char* const COLOR_RESET = "\033[0m";
const char* const COLOR_RED = "\033[31m";
const char* const COLOR_YELLOW = "\033[33m";
const char* const COLOR_ORANGE = "\033[38;5;208m";
const char* const COLOR_CYAN = "\033[36m";

// Helper function to get color for threat level
const char* ReportGenerator::getColorForThreatLevel(ThreatLevel level) noexcept {
    switch (level) {
        case ThreatLevel::CRITICAL: return COLOR_RED;
        case ThreatLevel::HIGH:     return COLOR_ORANGE;
        case ThreatLevel::MEDIUM:   return COLOR_YELLOW;
        case ThreatLevel::LOW:      return COLOR_CYAN;
        default:                    return COLOR_RESET;
    }
}

// Convert ThreatLevel to string
std::string ReportGenerator::threatLevelToString(ThreatLevel level) noexcept {
    switch (level) {
        case ThreatLevel::CRITICAL: return "CRITICAL";
        case ThreatLevel::HIGH:     return "HIGH";
        case ThreatLevel::MEDIUM:   return "MEDIUM";
        case ThreatLevel::LOW:      return "LOW";
        default:                    return "UNKNOWN";
    }
}

// Get current timestamp
std::string ReportGenerator::getCurrentTimestamp() noexcept {
    auto now = std::chrono::system_clock::now();
    auto in_time_t = std::chrono::system_clock::to_time_t(now);
    std::stringstream ss;
    ss << std::put_time(std::localtime(&in_time_t), "%Y-%m-%d %X");
    return ss.str();
}

// Validate filename
bool ReportGenerator::isValidFilename(const std::string& filename) noexcept {
    if (filename.empty() || filename.length() > MAX_FILENAME_LENGTH) {
        return false;
    }
    if (filename.find("..") != std::string::npos || filename[0] == '/') {
        return false; // No path traversal or absolute paths
    }
    return std::all_of(filename.begin(), filename.end(), [](char c) {
        return std::isalnum(c) || c == '_' || c == '-' || c == '.';
    });
}

bool ReportGenerator::isPathWritable(const std::string& filepath) noexcept {
    try {
        fs::path path(filepath);
        fs::path parent = path.parent_path();
        if (parent.empty()) { // Current directory
            parent = ".";
        }
        if (!fs::exists(parent) || !fs::is_directory(parent)) {
            return false;
        }
        // Check permissions
        auto perms = fs::status(parent).permissions();
        return (perms & fs::perms::owner_write) != fs::perms::none;
    } catch (...) {
        return false;
    }
}

// Print colored text
bool ReportGenerator::printColored(const std::string& text, const std::string& color_code) const noexcept {
    try {
        std::cout << color_code << text << COLOR_RESET << std::endl;
        return true;
    } catch (...) {
        return false;
    }
}

// Format a single threat report
std::string ReportGenerator::formatThreatReport(const ThreatReport& report) const {
    std::ostringstream oss;
    oss << REPORT_SEPARATOR << std::endl;
    oss << "Threat: " << report.threat_name << std::endl;
    oss << "Level: " << threatLevelToString(report.level) << std::endl;
    oss << "Description: " << report.description << std::endl;
    oss << "Confidence: " << std::fixed << std::setprecision(2) << report.confidence << "%" << std::endl;
    oss << "Mitigation: " << report.mitigation << std::endl;
    oss << "Timestamp: " << getCurrentTimestamp() << std::endl;
    return oss.str();
}

// Generate console report
void ReportGenerator::generateConsoleReport(const std::vector<ThreatReport>& reports) {
    std::lock_guard<std::mutex> lock(report_mutex_);
    printColored(REPORT_HEADER, COLOR_CYAN);
    if (reports.empty()) {
        printColored("No significant threats detected.", COLOR_CYAN);
        return;
    }
    for (const auto& report : reports) {
        const char* color = getColorForThreatLevel(report.level);
        printColored(formatThreatReport(report), color);
    }
}

// Generate file report
bool ReportGenerator::generateFileReport(const std::vector<ThreatReport>& reports, const std::string& filename) {
    if (!isValidFilename(filename)) {
        throw std::invalid_argument("Invalid or unsafe filename provided.");
    }
    if (!isPathWritable(filename)) {
        throw std::runtime_error("File path is not writable.");
    }

    std::string temp_filename = filename + ".tmp";
    std::ofstream outFile(temp_filename, std::ios::out | std::ios::trunc);
    if (!outFile.is_open()) {
        throw std::runtime_error("Could not open temporary file for writing.");
    }

    std::lock_guard<std::mutex> lock(report_mutex_);
    outFile << REPORT_HEADER << std::endl;
    if (reports.empty()) {
        outFile << "No significant threats detected." << std::endl;
    } else {
        for (const auto& report : reports) {
            outFile << formatThreatReport(report) << std::endl;
        }
    }
    outFile.close();

    try {
        fs::rename(temp_filename, filename);
    } catch (const fs::filesystem_error& e) {
        throw std::runtime_error("Failed to atomically move report file: " + std::string(e.what()));
    }

    return true;
}
