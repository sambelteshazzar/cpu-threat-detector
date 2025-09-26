#!/bin/bash

# Exit immediately if a command exits with a non-zero status.
set -e

# --- Helper Functions ---

# Log messages with a consistent format.
log() {
    echo "INFO: $1"
}

# Log error messages.
error() {
    echo "ERROR: $1" >&2
}

# Check if a command exists.
command_exists() {
    command -v "$1" &> /dev/null
}

# --- Distribution-specific Installation Functions ---

install_debian() {
    log "Updating package list for Debian/Ubuntu..."
    sudo apt-get update
    log "Installing dependencies for Debian/Ubuntu..."
    sudo apt-get install -y g++ build-essential linux-headers-$(uname -r) pkg-config qtbase5-dev libqt5charts5-dev
}

install_fedora() {
    log "Installing dependencies for Fedora/RHEL..."
    sudo dnf install -y gcc-c++ kernel-devel make pkg-config qt5-qtbase-devel qt5-qtcharts-devel
}

install_arch() {
    log "Updating system for Arch Linux..."
    sudo pacman -Syu --noconfirm
    log "Installing dependencies for Arch Linux..."
    sudo pacman -S --noconfirm gcc linux-headers make pkg-config qt5-base qt5-charts
}

install_suse() {
    log "Refreshing repositories for openSUSE..."
    sudo zypper refresh
    log "Installing dependencies for openSUSE..."
    sudo zypper install -y gcc-c++ kernel-devel make pkg-config libqt5-qtbase-devel libqt5-qtcharts-devel
}

# --- Main Script ---

main() {
    log "Installing dependencies for CPU Threat Detector..."

    local detected_distro
    
    if command_exists apt-get; then
        detected_distro="debian"
    elif command_exists dnf; then
        detected_distro="fedora"
    elif command_exists pacman; then
        detected_distro="arch"
    elif command_exists zypper; then
        detected_distro="suse"
    else
        error "Unsupported Linux distribution. Please install dependencies manually."
        exit 1
    fi

    log "Detected distribution: ${detected_distro}"

    case "${detected_distro}" in
        debian)
            install_debian
            ;;
        fedora)
            install_fedora
            ;;
        arch)
            install_arch
            ;;
        suse)
            install_suse
            ;;
    esac

    log "Dependencies installed successfully!"
}

# Execute the main function
main "$@"