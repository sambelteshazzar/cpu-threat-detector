#include "anomaly_detector.h"
#include "common/common.h"

#include <vector>
#include <numeric>
#include <cmath>
#include <algorithm>

// Constructor: Initializes the detector with a specific window size.
AnomalyDetector::AnomalyDetector(size_t window_size)
    : window_size_(window_size) {}

/**
 * @brief Adds a new data point (CPUStats) to the historical data.
 * 
 * Maintains a sliding window of historical data by adding the new stats
 * and removing the oldest if the window size is exceeded.
 */
void AnomalyDetector::addDataPoint(const CPUStats& stats) {
    if (history_.size() >= window_size_) {
        history_.pop_front();
    }
    history_.push_back(stats);
}

/**
 * @brief Extracts a feature vector from a CPUStats object.
 * 
 * Converts the complex CPUStats structure into a simple vector of doubles
 * for statistical analysis.
 */
std::vector<double> AnomalyDetector::extractFeatureVector(const CPUStats& stats) {
    return {
        stats.usage_percent,
        stats.temperature,
        static_cast<double>(stats.frequency),
        static_cast<double>(stats.context_switches),
        static_cast<double>(stats.interrupts)
    };
}

/**
 * @brief Calculates the Z-score for a given value against a history of values.
 * 
 * The Z-score measures how many standard deviations a data point is from the mean.
 * A high Z-score indicates an unusual value.
 */
double AnomalyDetector::calculateZScore(double value, const std::vector<double>& history) {
    if (history.size() < 2) {
        return 0.0; // Not enough data to calculate Z-score
    }

    // Calculate mean
    double sum = std::accumulate(history.begin(), history.end(), 0.0);
    double mean = sum / history.size();

    // Calculate standard deviation
    double sq_sum = std::inner_product(history.begin(), history.end(), history.begin(), 0.0);
    double std_dev = std::sqrt(sq_sum / history.size() - mean * mean);

    if (std_dev < 1e-6) {
        return 0.0; // Avoid division by zero if standard deviation is negligible
    }

    return (value - mean) / std_dev;
}

/**
 * @brief Detects if the current CPU statistics are anomalous.
 * 
 * Compares the current CPU stats against the historical data. An anomaly is
 * detected if any feature's Z-score exceeds a predefined threshold (e.g., 3.0).
 */
bool AnomalyDetector::detectAnomaly(const CPUStats& current) {
    if (history_.size() < window_size_ / 2) {
        // Not enough historical data to make a reliable judgment
        return false;
    }

    std::vector<double> current_features = extractFeatureVector(current);
    
    // Transpose the historical data from a deque of structs to a vector of vectors (features)
    std::vector<std::vector<double>> historical_features(current_features.size());
    for (const auto& stats : history_) {
        std::vector<double> features = extractFeatureVector(stats);
        for (size_t i = 0; i < features.size(); ++i) {
            historical_features[i].push_back(features[i]);
        }
    }

    // Check the Z-score for each feature
    for (size_t i = 0; i < current_features.size(); ++i) {
        double z_score = calculateZScore(current_features[i], historical_features[i]);
        // A Z-score > 3.0 is often considered an outlier/anomaly
        if (std::abs(z_score) > 3.0) {
            return true; // Anomaly detected
        }
    }

    return false; // No anomalies detected
}
