#include "main_window.h"
#include "report_generator.h" // Include for threatLevelToString
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QSplitter>
#include <QLabel>
#include <QTableWidget>
#include <QHeaderView>
#include <QtCharts/QChart>
#include <QtCharts/QLineSeries>
#include <QtCharts/QValueAxis>

QT_CHARTS_USE_NAMESPACE

// Stylesheet for the status indicator
const QString GREEN_STYLE = "background-color: #2ecc71; border-radius: 10px;";
const QString YELLOW_STYLE = "background-color: #f1c40f; border-radius: 10px;";
const QString ORANGE_STYLE = "background-color: #e67e22; border-radius: 10px;";
const QString RED_STYLE = "background-color: #e74c3c; border-radius: 10px;";

// Colors for table rows
const QColor CRITICAL_COLOR = QColor(231, 76, 60, 50); // Light red
const QColor HIGH_COLOR = QColor(230, 126, 34, 50); // Light orange
const QColor MEDIUM_COLOR = QColor(241, 196, 15, 50); // Light yellow

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent),
      config_("config.json"),
      threat_detector_(config_),
      chart_view_(nullptr),
      chart_(nullptr),
      cpu_series_(nullptr)
{
    monitor_.initialize();
    setupUi();
    setupChart();

    // Timer for checking threats (less frequent)
    threat_timer_ = new QTimer(this);
    connect(threat_timer_, &QTimer::timeout, this, &MainWindow::checkForThreats, Qt::QueuedConnection);
    threat_timer_->start(5000); // Check for threats every 5 seconds

    // Timer for updating the graph (more frequent)
    graph_update_timer_ = new QTimer(this);
    connect(graph_update_timer_, &QTimer::timeout, this, &MainWindow::updateGraph);
    graph_update_timer_->start(1000); // Update graph every 1 second

    checkForThreats();
    updateGraph();
}

MainWindow::~MainWindow() {}

void MainWindow::setupUi() {
    setWindowTitle("CPU Threat Detector");
    setMinimumSize(800, 600);

    QWidget *centralWidget = new QWidget(this);
    setCentralWidget(centralWidget);

    QVBoxLayout *mainLayout = new QVBoxLayout(centralWidget);
    
    // Status Bar Layout
    QHBoxLayout *statusLayout = new QHBoxLayout();
    QLabel *statusLabel = new QLabel("System Status:", this);
    status_indicator_label_ = new QLabel(this);
    status_indicator_label_->setFixedSize(20, 20);
    status_indicator_label_->setStyleSheet(GREEN_STYLE);
    statusLayout->addWidget(statusLabel);
    statusLayout->addWidget(status_indicator_label_);
    statusLayout->addStretch(); // Pushes status to the left
    mainLayout->addLayout(statusLayout);

    // Splitter for chart and log
    QSplitter *splitter = new QSplitter(Qt::Vertical, this);
    mainLayout->addWidget(splitter);

    // Chart View
    chart_view_ = new QChartView(this);
    chart_view_->setRenderHint(QPainter::Antialiasing);
    splitter->addWidget(chart_view_);

    // Report Table Widget
    report_table_widget_ = new QTableWidget(this);
    report_table_widget_->setColumnCount(3);
    report_table_widget_->setHorizontalHeaderLabels({"Level", "Threat", "Description"});
    report_table_widget_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    report_table_widget_->verticalHeader()->setVisible(false);
    report_table_widget_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    splitter->addWidget(report_table_widget_);

    splitter->setSizes({400, 200}); // Initial sizes for chart and log
}

void MainWindow::setupChart() {
    chart_ = new QChart();
    chart_->setTitle("Real-Time CPU Usage");

    cpu_series_ = new QSplineSeries();
    cpu_series_->setName("CPU Usage");
    chart_->addSeries(cpu_series_);

    QValueAxis *axisX = new QValueAxis;
    axisX->setRange(0, 60); // 60 seconds window
    axisX->setLabelFormat("%ds");
    axisX->setTitleText("Time");
    chart_->addAxis(axisX, Qt::AlignBottom);
    cpu_series_->attachAxis(axisX);

    QValueAxis *axisY = new QValueAxis;
    axisY->setRange(0, 100);
    axisY->setTitleText("Usage (%)");
    chart_->addAxis(axisY, Qt::AlignLeft);
    cpu_series_->attachAxis(axisY);

    chart_view_->setChart(chart_);
}

void MainWindow::updateGraph() {
    CPUStats stats = monitor_.getCPUStats();
    double usage = stats.usage_percent;

    if (cpu_usage_history_.size() >= 60) {
        cpu_usage_history_.pop_front();
    }
    cpu_usage_history_.push_back(usage);

    QList<QPointF> points;
    for (int i = 0; i < cpu_usage_history_.size(); ++i) {
        points.append(QPointF(i, cpu_usage_history_[i]));
    }

    cpu_series_->replace(points);
    chart_->axes(Qt::Horizontal).first()->setRange(0, qMax(60, cpu_usage_history_.size()));
}

void MainWindow::checkForThreats() {
    QMutexLocker locker(&mutex_);
    std::vector<ThreatReport> reports = threat_detector_.analyzeSystem();

    // Determine the highest threat level for the status indicator
    ThreatLevel maxLevel = ThreatLevel::LOW;
    if (!reports.empty()) {
        maxLevel = (*std::max_element(reports.begin(), reports.end(), [](const auto& a, const auto& b) {
            return a.level < b.level;
        })).level;
    }

    switch (maxLevel) {
        case ThreatLevel::CRITICAL:
            status_indicator_label_->setStyleSheet(RED_STYLE);
            break;
        case ThreatLevel::HIGH:
            status_indicator_label_->setStyleSheet(ORANGE_STYLE);
            break;
        case ThreatLevel::MEDIUM:
            status_indicator_label_->setStyleSheet(YELLOW_STYLE);
            break;
        default:
            status_indicator_label_->setStyleSheet(GREEN_STYLE);
            break;
    }

    // Populate the table
    report_table_widget_->setSortingEnabled(false);
    report_table_widget_->setRowCount(0);
    if (reports.empty()) {
        return;
    }

    for (const auto& report : reports) {
        int row = report_table_widget_->rowCount();
        report_table_widget_->insertRow(row);

        QTableWidgetItem *levelItem = new QTableWidgetItem(QString::fromStdString(ReportGenerator::threatLevelToString(report.level)));
        QTableWidgetItem *threatItem = new QTableWidgetItem(QString::fromStdString(report.threat_name));
        QTableWidgetItem *descItem = new QTableWidgetItem(QString::fromStdString(report.description));

        QColor rowColor;
        switch (report.level) {
            case ThreatLevel::CRITICAL: rowColor = CRITICAL_COLOR; break;
            case ThreatLevel::HIGH:     rowColor = HIGH_COLOR; break;
            case ThreatLevel::MEDIUM:   rowColor = MEDIUM_COLOR; break;
            default: break;
        }

        if (rowColor.isValid()) { // Only set color if it's not default
            levelItem->setBackground(rowColor);
            threatItem->setBackground(rowColor);
            descItem->setBackground(rowColor);
        }

        report_table_widget_->setItem(row, 0, levelItem);
        report_table_widget_->setItem(row, 1, threatItem);
        report_table_widget_->setItem(row, 2, descItem);
    }
    report_table_widget_->setSortingEnabled(true);
}