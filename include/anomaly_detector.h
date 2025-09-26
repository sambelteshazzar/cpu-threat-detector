#ifndef ANOMALY_DETECTOR_H
#define ANOMALY_DETECTOR_H

#include "common/common.h"
#include <vector>
#include <deque>

/**
 * @class AnomalyDetector
 * @brief Detects anomalies in CPU statistics using a sliding window.
 *
 * This class maintains a history of CPU statistics and uses statistical methods
 * to identify anomalous behavior.
 */
class AnomalyDetector {
public:
    /**
     * @brief Constructs an AnomalyDetector with a given window size.
     * @param window_size The number of historical data points to consider.
     */
    AnomalyDetector(size_t window_size = 100);

    /**
     * @brief Adds a new data point to the history.
     * @param stats The CPUStats object to add.
     */
    void addDataPoint(const CPUStats& stats);

    /**
     * @brief Detects if the current CPU statistics are anomalous.
     * @param current The current CPUStats to evaluate.
     * @return True if an anomaly is detected, false otherwise.
     */
    bool detectAnomaly(const CPUStats& current);

    /**
     * @brief Calculates the Z-score of a value given a history.
     * @param value The value to calculate the Z-score for.
     * @param history The history of values to compare against.
     * @return The calculated Z-score.
     */
    double calculateZScore(double value, const std::vector<double>& history);
    
private:
    std::deque<CPUStats> history_; ///< A deque to store the history of CPU stats.
    size_t window_size_;           ///< The size of the sliding window.
    
    std::vector<double> extractFeatureVector(const CPUStats& stats);
};

#endif