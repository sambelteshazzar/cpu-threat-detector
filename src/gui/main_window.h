#ifndef MAIN_WINDOW_H
#define MAIN_WINDOW_H

#include <QMainWindow>
#include <QTextEdit>
#include <QTimer>
#include <QMutex>
#include <QtCharts/QChartView>
#include <QtCharts/QSplineSeries>

#include "common/threat_detector.h"
#include "config.h"
#include "system_monitor.h"

#include <QLabel>
#include <QTableWidget>

QT_CHARTS_USE_NAMESPACE

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    MainWindow(QWidget *parent = nullptr);
    ~MainWindow();

private slots:
    void checkForThreats();
    void updateGraph();

private:
    void setupUi();
    void setupChart();

    // UI Components
    QTableWidget *report_table_widget_;
    QLabel *status_indicator_label_;

    // Timers & Logic
    QTimer *threat_timer_;
    Config config_;
    ThreatDetector threat_detector_;
    QMutex mutex_;

    // Chart components
    QChartView *chart_view_;
    QChart *chart_;
    QSplineSeries *cpu_series_;
    QTimer *graph_update_timer_;
    QList<qreal> cpu_usage_history_;
    SystemMonitor monitor_;
};

#endif // MAIN_WINDOW_H
