# CPU Threat Detector for Linux

[![Build Status](https://img.shields.io/travis/your_username/your_repository.svg)](https://travis-ci.org/your_username/your_repository)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

A comprehensive C++-based security tool for detecting CPU-related threats and anomalies on Linux systems, featuring a real-time graphical dashboard.

---

*TODO: Add a screenshot of the new GUI here! A good screenshot makes a huge difference.*

`![GUI Screenshot](docs/screenshot.png)`

---

## Table of Contents

- [Features](#features)
- [Supported Distributions](#supported-distributions)
- [Installation](#installation)
- [Building from Source](#building-from-source)
- [Usage](#usage)
- [Configuration](#configuration)
- [Troubleshooting](#troubleshooting)
- [Contributing](#contributing)
- [License](#license)

## Features

- **Rich GUI Dashboard**: A user-friendly graphical interface for monitoring and threat analysis.
  - **Live CPU Graph**: A real-time chart displaying CPU usage over a 60-second window.
  - **At-a-Glance Status Indicator**: A colored circle that shows the current system threat level (Green, Yellow, Orange, Red).
  - **Interactive Threat Log**: A sortable, color-coded table displaying all detected threats.
- **Malware Signature Detection**: Identifies known malware by checking running process names against a configurable blacklist.
- **Real-time CPU Monitoring**: Tracks CPU usage, temperature, and frequency.
- **Threshold Alerts**: Customizable alerts for high CPU temperature and usage.
- **Process Anomaly Detection**: Identifies unusual spikes in the number of running processes.
- **Spectre/Meltdown Detection**: Checks for vulnerabilities by reading the kernel's mitigation status.

## Supported Distributions

- Debian/Ubuntu/Mint
- Fedora/RHEL/CentOS
- Arch/Manjaro
- openSUSE

## Installation

1.  **Clone the repository**:
    ```bash
    git clone https://github.com/sambelteshazzar/cpu-threat-detector.git
    cd cpu-threat-detector
    ```

2.  **Install dependencies**:
    Our comprehensive script will attempt to install all necessary dependencies for your distribution.
    ```bash
    ./scripts/install_dependencies.sh
    ```
    **Note**: This script may require root privileges to install packages.

3.  **Build the project**:
    ```bash
    make
    ```

## Building from Source

If you prefer to build the project manually, follow these steps:

1.  **Install dependencies**:
    - **GCC** (version 7 or later)
    - **make**
    - **pkg-config**
    - **Qt5** (core, gui, widgets, charts)

2.  **Build the project**:
    ```bash
    make
    ```

## Usage

- **Run the GUI Application**:
  ```bash
  ./cpu_threat_detector
  ```

- **Run in continuous monitoring (CLI) mode**:
  ```bash
  ./cpu_threat_detector --continuous
  ```

## Configuration

The tool is configured via two files:

### 1. `config.json`
This file controls monitoring thresholds and feature toggles.

```json
{
  "cpu_temp_threshold": 85,
  "cpu_usage_threshold": 90,
  "process_anomaly_threshold": 50,
  "enable_spectre_meltdown_check": true,
  "max_processes": 400,
  "log_file": "/var/log/cpu_threat_detector.log"
}
```

### 2. `malware_signatures.txt`
This file contains a blacklist of process names to detect as malware. Add one process name per line. Lines starting with `#` are ignored.

```
mrig
minerd
svchost.exe
```

## Troubleshooting

- **Segmentation Fault**: If you encounter a segmentation fault, please try rebuilding the project with debugging symbols (`make clean && make CXXFLAGS+=-g`) and run it with `gdb` to get a backtrace. Please open an issue on GitHub with the backtrace.

- **Permission Denied**: The application may require root privileges to access certain system files. If you see permission denied errors, try running the application with `sudo`.

## Contributing

Contributions are welcome! Please follow these steps:

1.  Fork the repository.
2.  Create a new branch (`git checkout -b feature/your-feature`).
3.  Make your changes and commit them with a descriptive message.
4.  Push to the branch (`git push origin feature/your-feature`).
5.  Open a pull request with a clear description of your changes.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.