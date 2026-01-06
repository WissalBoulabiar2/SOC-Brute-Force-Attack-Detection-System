#!/bin/bash

# =====================================================================
# SOC Brute Force Detection - Setup and Test Script
# =====================================================================

set -e  # Exit on error

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

print_header() {
    echo -e "\n${CYAN}╔═══════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${CYAN}║$1${NC}"
    echo -e "${CYAN}╚═══════════════════════════════════════════════════════════════╝${NC}\n"
}

print_success() {
    echo -e "${GREEN}[✓]${NC} $1"
}

print_info() {
    echo -e "${CYAN}[*]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[!]${NC} $1"
}

print_error() {
    echo -e "${RED}[✗]${NC} $1"
}

# Check prerequisites
check_prerequisites() {
    print_header "Checking Prerequisites"
    
    # Check GCC
    if command -v gcc &> /dev/null; then
        print_success "GCC compiler found: $(gcc --version | head -n1)"
    else
        print_error "GCC compiler not found. Please install GCC."
        exit 1
    fi
    
    # Check Python
    if command -v python3 &> /dev/null; then
        print_success "Python 3 found: $(python3 --version)"
    else
        print_error "Python 3 not found. Please install Python 3."
        exit 1
    fi
    
    # Check Make
    if command -v make &> /dev/null; then
        print_success "Make utility found: $(make --version | head -n1)"
    else
        print_error "Make utility not found. Please install Make."
        exit 1
    fi
}

# Build the project
build_project() {
    print_header "Building SOC Detection System"
    
    print_info "Compiling C detector..."
    make build
    
    if [ -f "./brute_force_detector" ]; then
        print_success "C detector compiled successfully"
    else
        print_error "Compilation failed"
        exit 1
    fi
}

# Generate sample logs
generate_logs() {
    print_header "Generating Sample Authentication Logs"
    
    print_info "Generating mixed scenario logs..."
    python3 src/log_generator.py mixed
    
    print_info "Generating attack scenario logs..."
    python3 src/log_generator.py attack
    
    print_info "Generating normal scenario logs..."
    python3 src/log_generator.py normal
    
    print_success "All sample logs generated"
}

# Run detection tests
run_detection() {
    print_header "Running Detection Analysis"
    
    print_info "Testing C detector on mixed scenario..."
    ./brute_force_detector logs/auth_mixed.log
    
    echo ""
    read -p "Press Enter to continue with Python analyzer..."
    
    print_info "Running Python advanced analyzer..."
    python3 src/advanced_analyzer.py logs/auth_mixed.log
}

# Show results
show_results() {
    print_header "Analysis Results"
    
    if [ -f "reports/security_alerts.txt" ]; then
        print_success "Security alerts generated"
        print_info "Preview of security_alerts.txt:"
        echo ""
        head -n 20 reports/security_alerts.txt
        echo ""
        print_info "Full report: reports/security_alerts.txt"
    fi
    
    if [ -f "reports/detailed_analysis.txt" ]; then
        print_success "Detailed analysis generated"
        print_info "Full report: reports/detailed_analysis.txt"
    fi
    
    if [ -f "reports/alerts.json" ]; then
        print_success "JSON data exported"
        print_info "SIEM-ready data: reports/alerts.json"
    fi
}

# Main menu
show_menu() {
    clear
    echo -e "${CYAN}"
    echo "╔═══════════════════════════════════════════════════════════════╗"
    echo "║                                                               ║"
    echo "║          SOC BRUTE FORCE ATTACK DETECTION SYSTEM              ║"
    echo "║                                                               ║"
    echo "║                    Setup & Test Script                        ║"
    echo "║                                                               ║"
    echo "╚═══════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
    echo ""
    echo "Choose an option:"
    echo ""
    echo "  1) Full Setup & Demo (Recommended for first run)"
    echo "  2) Build C Detector Only"
    echo "  3) Generate Sample Logs Only"
    echo "  4) Run Detection on Mixed Scenario"
    echo "  5) Run Detection on Attack Scenario"
    echo "  6) Run Python Advanced Analyzer"
    echo "  7) Clean Project (Remove generated files)"
    echo "  8) View Reports"
    echo "  9) Help & Documentation"
    echo "  0) Exit"
    echo ""
    read -p "Enter choice [0-9]: " choice
    
    case $choice in
        1)
            full_demo
            ;;
        2)
            build_project
            ;;
        3)
            generate_logs
            ;;
        4)
            run_mixed_detection
            ;;
        5)
            run_attack_detection
            ;;
        6)
            run_python_analyzer
            ;;
        7)
            clean_project
            ;;
        8)
            view_reports
            ;;
        9)
            show_help
            ;;
        0)
            exit 0
            ;;
        *)
            print_error "Invalid option"
            ;;
    esac
    
    echo ""
    read -p "Press Enter to continue..."
    show_menu
}

full_demo() {
    check_prerequisites
    build_project
    generate_logs
    run_detection
    show_results
}

run_mixed_detection() {
    if [ ! -f "logs/auth_mixed.log" ]; then
        print_warning "Mixed scenario logs not found. Generating..."
        python3 src/log_generator.py mixed
    fi
    print_info "Running C detector on mixed scenario..."
    ./brute_force_detector logs/auth_mixed.log
}

run_attack_detection() {
    if [ ! -f "logs/auth_attack.log" ]; then
        print_warning "Attack scenario logs not found. Generating..."
        python3 src/log_generator.py attack
    fi
    print_info "Running C detector on attack scenario..."
    ./brute_force_detector logs/auth_attack.log
}

run_python_analyzer() {
    if [ ! -f "logs/auth_mixed.log" ]; then
        print_warning "Mixed scenario logs not found. Generating..."
        python3 src/log_generator.py mixed
    fi
    print_info "Running Python advanced analyzer..."
    python3 src/advanced_analyzer.py logs/auth_mixed.log
}

clean_project() {
    print_info "Cleaning project..."
    make clean
    print_success "Project cleaned"
}

view_reports() {
    print_header "Available Reports"
    
    if [ -f "reports/security_alerts.txt" ]; then
        print_success "reports/security_alerts.txt"
    fi
    
    if [ -f "reports/detailed_analysis.txt" ]; then
        print_success "reports/detailed_analysis.txt"
    fi
    
    if [ -f "reports/alerts.json" ]; then
        print_success "reports/alerts.json"
    fi
    
    echo ""
    read -p "Enter report filename to view (or press Enter to skip): " report_file
    
    if [ -n "$report_file" ] && [ -f "$report_file" ]; then
        less "$report_file"
    fi
}

show_help() {
    print_header "Help & Documentation"
    
    cat << EOF
SOC Brute Force Detection System - Quick Reference

BASIC USAGE:
  1. Run option 1 for a full demonstration
  2. Generated logs will be in logs/ directory
  3. Detection results will be in reports/ directory

MANUAL COMMANDS:
  make build           - Compile the C detector
  make generate-logs   - Generate sample logs
  make run-mixed       - Run on mixed scenario
  make demo            - Full automated demo
  make clean           - Remove generated files

LOG SCENARIOS:
  - normal: Only legitimate authentication traffic
  - mixed: Realistic mix of normal + attack traffic
  - attack: Heavy attack scenario with multiple threats

OUTPUT FILES:
  - security_alerts.txt: Real-time C detector alerts
  - detailed_analysis.txt: Comprehensive Python analysis
  - alerts.json: Structured data for SIEM integration

DETECTION THRESHOLDS:
  - MEDIUM: 5-9 failed attempts
  - HIGH: 10-19 failed attempts
  - CRITICAL: 20+ failed attempts

For more information, see README.md
EOF
}

# Script entry point
if [ "$1" == "--auto" ]; then
    # Non-interactive mode
    full_demo
else
    # Interactive menu
    show_menu
fi
