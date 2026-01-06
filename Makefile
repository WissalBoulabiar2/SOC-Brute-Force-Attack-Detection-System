# ====================================================================
# SOC Brute Force Detection System - Makefile
# ====================================================================

CC = gcc
CFLAGS = -Wall -Wextra -O2 -std=c11
TARGET = brute_force_detector
SRC = src/brute_force_detector.c
LOGS_DIR = logs
REPORTS_DIR = reports

# Default target
all: build

# Build the C detector
build:
	@echo "Compiling SOC Brute Force Detector..."
	@mkdir -p $(LOGS_DIR) $(REPORTS_DIR)
	$(CC) $(CFLAGS) $(SRC) -o $(TARGET)
	@echo "Build complete: ./$(TARGET)"

# Generate sample logs
generate-logs:
	@echo "Generating sample authentication logs..."
	@mkdir -p $(LOGS_DIR)
	@chmod +x src/log_generator.py
	@python3 src/log_generator.py mixed
	@python3 src/log_generator.py attack
	@python3 src/log_generator.py normal

# Run C detector on mixed scenario
run-mixed: build
	@echo "Running detector on mixed scenario logs..."
	./$(TARGET) $(LOGS_DIR)/auth_mixed.log

# Run C detector on attack scenario
run-attack: build
	@echo "Running detector on attack scenario logs..."
	./$(TARGET) $(LOGS_DIR)/auth_attack.log

# Run C detector on normal scenario
run-normal: build
	@echo "Running detector on normal scenario logs..."
	./$(TARGET) $(LOGS_DIR)/auth_normal.log

# Run Python advanced analyzer
analyze-mixed:
	@echo "Running advanced Python analyzer..."
	@chmod +x src/advanced_analyzer.py
	@python3 src/advanced_analyzer.py $(LOGS_DIR)/auth_mixed.log

analyze-attack:
	@echo "Running advanced Python analyzer on attack logs..."
	@chmod +x src/advanced_analyzer.py
	@python3 src/advanced_analyzer.py $(LOGS_DIR)/auth_attack.log

# Full demo workflow
demo: clean build generate-logs run-mixed analyze-mixed
	@echo ""
	@echo "========================================="
	@echo "Demo complete! Check reports/ directory"
	@echo "========================================="

# Clean build artifacts
clean:
	@echo "Cleaning build artifacts..."
	@rm -f $(TARGET)
	@rm -f $(LOGS_DIR)/*.log
	@rm -f $(REPORTS_DIR)/*.txt
	@rm -f $(REPORTS_DIR)/*.json

# Deep clean (remove all generated files)
distclean: clean
	@rm -rf $(LOGS_DIR) $(REPORTS_DIR)

# Help target
help:
	@echo "SOC Brute Force Detection System - Available Commands"
	@echo "======================================================"
	@echo "  make build          - Compile the C detector"
	@echo "  make generate-logs  - Generate sample auth logs"
	@echo "  make run-mixed      - Run detector on mixed logs"
	@echo "  make run-attack     - Run detector on attack logs"
	@echo "  make run-normal     - Run detector on normal logs"
	@echo "  make analyze-mixed  - Run Python analyzer on mixed logs"
	@echo "  make analyze-attack - Run Python analyzer on attack logs"
	@echo "  make demo           - Full demonstration workflow"
	@echo "  make clean          - Remove build artifacts"
	@echo "  make help           - Show this help message"

.PHONY: all build generate-logs run-mixed run-attack run-normal analyze-mixed analyze-attack demo clean distclean help
