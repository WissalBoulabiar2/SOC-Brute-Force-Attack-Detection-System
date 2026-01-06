/*
 * =====================================================================
 * SOC Brute Force Attack Detection System
 * =====================================================================
 * Author: Yassine Mkacher
 * Purpose: Simulates SOC Analyst workflow for detecting brute-force
 *          authentication attacks from Linux auth logs
 * =====================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdbool.h>

// Configuration Constants
#define MAX_LINE_LENGTH 1024
#define MAX_IP_LENGTH 46        // IPv6 max length
#define MAX_USERNAME_LENGTH 64
#define MAX_HASH_SIZE 1000
#define ALERT_THRESHOLD 5       // Failed attempts before alert
#define TIME_WINDOW 300         // 5 minutes in seconds
#define HIGH_SEVERITY_THRESHOLD 10
#define CRITICAL_SEVERITY_THRESHOLD 20

// Color codes for terminal output
#define COLOR_RED     "\x1b[31m"
#define COLOR_YELLOW  "\x1b[33m"
#define COLOR_GREEN   "\x1b[32m"
#define COLOR_CYAN    "\x1b[36m"
#define COLOR_RESET   "\x1b[0m"

// Attack pattern structure
typedef struct {
    char ip_address[MAX_IP_LENGTH];
    char username[MAX_USERNAME_LENGTH];
    int failed_attempts;
    time_t first_attempt;
    time_t last_attempt;
    bool alerted;
    char severity[16];
} AttackPattern;

// Hash table for IP tracking
typedef struct HashNode {
    AttackPattern attack;
    struct HashNode *next;
} HashNode;

// Global statistics
typedef struct {
    int total_logs_processed;
    int total_failed_attempts;
    int total_successful_logins;
    int alerts_generated;
    int critical_alerts;
    int high_alerts;
    int medium_alerts;
    time_t scan_start;
    time_t scan_end;
} ScanStatistics;

// Function prototypes
unsigned int hash_function(const char *ip);
void init_hash_table(HashNode **hash_table);
void insert_or_update(HashNode **hash_table, const char *ip, const char *username, time_t timestamp);
void parse_log_line(const char *line, char *ip, char *username, bool *is_failed, time_t *timestamp);
void detect_brute_force(HashNode **hash_table, FILE *alert_file);
void print_statistics(ScanStatistics *stats);
void generate_alert(AttackPattern *attack, FILE *alert_file);
void free_hash_table(HashNode **hash_table);
char* get_timestamp_string(time_t t);
void print_banner();

// =====================================================================
// Hash Function - Simple hash for IP addresses
// =====================================================================
unsigned int hash_function(const char *ip) {
    unsigned int hash = 0;
    while (*ip) {
        hash = (hash * 31) + (*ip++);
    }
    return hash % MAX_HASH_SIZE;
}

// =====================================================================
// Initialize Hash Table
// =====================================================================
void init_hash_table(HashNode **hash_table) {
    for (int i = 0; i < MAX_HASH_SIZE; i++) {
        hash_table[i] = NULL;
    }
}

// =====================================================================
// Insert or Update Attack Pattern
// =====================================================================
void insert_or_update(HashNode **hash_table, const char *ip, const char *username, time_t timestamp) {
    unsigned int index = hash_function(ip);
    HashNode *current = hash_table[index];
    
    // Search for existing IP
    while (current != NULL) {
        if (strcmp(current->attack.ip_address, ip) == 0) {
            // Update existing entry
            current->attack.failed_attempts++;
            current->attack.last_attempt = timestamp;
            
            // Update severity based on attempt count
            if (current->attack.failed_attempts >= CRITICAL_SEVERITY_THRESHOLD) {
                strcpy(current->attack.severity, "CRITICAL");
            } else if (current->attack.failed_attempts >= HIGH_SEVERITY_THRESHOLD) {
                strcpy(current->attack.severity, "HIGH");
            } else {
                strcpy(current->attack.severity, "MEDIUM");
            }
            return;
        }
        current = current->next;
    }
    
    // Create new entry
    HashNode *new_node = (HashNode *)malloc(sizeof(HashNode));
    if (new_node == NULL) {
        fprintf(stderr, "Memory allocation failed!\n");
        return;
    }
    
    strcpy(new_node->attack.ip_address, ip);
    strcpy(new_node->attack.username, username);
    new_node->attack.failed_attempts = 1;
    new_node->attack.first_attempt = timestamp;
    new_node->attack.last_attempt = timestamp;
    new_node->attack.alerted = false;
    strcpy(new_node->attack.severity, "LOW");
    
    // Insert at beginning of chain
    new_node->next = hash_table[index];
    hash_table[index] = new_node;
}

// =====================================================================
// Parse Log Line - Extract IP, username, status, timestamp
// =====================================================================
void parse_log_line(const char *line, char *ip, char *username, bool *is_failed, time_t *timestamp) {
    *is_failed = false;
    *timestamp = time(NULL); // Default to current time
    
    // Check for failed authentication patterns
    if (strstr(line, "Failed password") != NULL || 
        strstr(line, "authentication failure") != NULL ||
        strstr(line, "Invalid user") != NULL) {
        *is_failed = true;
    }
    
    // Extract IP address (look for "from" followed by IP)
    const char *from_ptr = strstr(line, "from ");
    if (from_ptr != NULL) {
        from_ptr += 5; // Skip "from "
        int i = 0;
        while (*from_ptr && *from_ptr != ' ' && i < MAX_IP_LENGTH - 1) {
            ip[i++] = *from_ptr++;
        }
        ip[i] = '\0';
    }
    
    // Extract username (look for "for" followed by username)
    const char *for_ptr = strstr(line, "for ");
    if (for_ptr != NULL) {
        for_ptr += 4; // Skip "for "
        int i = 0;
        while (*for_ptr && *for_ptr != ' ' && i < MAX_USERNAME_LENGTH - 1) {
            username[i++] = *for_ptr++;
        }
        username[i] = '\0';
    } else {
        // Try alternative pattern: "user username"
        const char *user_ptr = strstr(line, "user ");
        if (user_ptr != NULL) {
            user_ptr += 5;
            int i = 0;
            while (*user_ptr && *user_ptr != ' ' && i < MAX_USERNAME_LENGTH - 1) {
                username[i++] = *user_ptr++;
            }
            username[i] = '\0';
        } else {
            strcpy(username, "unknown");
        }
    }
    
    // Simple timestamp parsing (Month Day HH:MM:SS)
    // For demo purposes, we'll use current time
    // In production, parse actual timestamp from log
}

// =====================================================================
// Detect Brute Force Attacks
// =====================================================================
void detect_brute_force(HashNode **hash_table, FILE *alert_file) {
    printf("\n" COLOR_CYAN "=== SOC ANALYSIS: Scanning for Brute Force Patterns ===" COLOR_RESET "\n\n");
    
    for (int i = 0; i < MAX_HASH_SIZE; i++) {
        HashNode *current = hash_table[i];
        
        while (current != NULL) {
            AttackPattern *attack = &current->attack;
            
            // Check if threshold exceeded
            if (attack->failed_attempts >= ALERT_THRESHOLD && !attack->alerted) {
                generate_alert(attack, alert_file);
                attack->alerted = true;
            }
            
            current = current->next;
        }
    }
}

// =====================================================================
// Generate Security Alert
// =====================================================================
void generate_alert(AttackPattern *attack, FILE *alert_file) {
    const char *color;
    
    // Determine severity color
    if (strcmp(attack->severity, "CRITICAL") == 0) {
        color = COLOR_RED;
    } else if (strcmp(attack->severity, "HIGH") == 0) {
        color = COLOR_YELLOW;
    } else {
        color = COLOR_CYAN;
    }
    
    // Console alert
    printf("%s╔═══════════════════════════════════════════════════════════════╗%s\n", color, COLOR_RESET);
    printf("%s║                    SECURITY ALERT GENERATED                   ║%s\n", color, COLOR_RESET);
    printf("%s╠═══════════════════════════════════════════════════════════════╣%s\n", color, COLOR_RESET);
    printf("%s║ Severity:        %-44s ║%s\n", color, attack->severity, COLOR_RESET);
    printf("%s║ Attack Type:     Brute Force Authentication                   ║%s\n", color, COLOR_RESET);
    printf("%s║ Source IP:       %-44s ║%s\n", color, attack->ip_address, COLOR_RESET);
    printf("%s║ Target User:     %-44s ║%s\n", color, attack->username, COLOR_RESET);
    printf("%s║ Failed Attempts: %-44d ║%s\n", color, attack->failed_attempts, COLOR_RESET);
    printf("%s║ First Seen:      %-44s ║%s\n", color, get_timestamp_string(attack->first_attempt), COLOR_RESET);
    printf("%s║ Last Seen:       %-44s ║%s\n", color, get_timestamp_string(attack->last_attempt), COLOR_RESET);
    printf("%s╠═══════════════════════════════════════════════════════════════╣%s\n", color, COLOR_RESET);
    printf("%s║ Recommended Action: Block IP, Review Logs, Update IDS Rules  ║%s\n", color, COLOR_RESET);
    printf("%s╚═══════════════════════════════════════════════════════════════╝%s\n\n", color, COLOR_RESET);
    
    // Write to alert file
    fprintf(alert_file, "ALERT: %s | IP: %s | User: %s | Attempts: %d | First: %s | Last: %s\n",
            attack->severity,
            attack->ip_address,
            attack->username,
            attack->failed_attempts,
            get_timestamp_string(attack->first_attempt),
            get_timestamp_string(attack->last_attempt));
}

// =====================================================================
// Get Timestamp String
// =====================================================================
char* get_timestamp_string(time_t t) {
    static char buffer[64];
    struct tm *tm_info = localtime(&t);
    strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S", tm_info);
    return buffer;
}

// =====================================================================
// Print Scan Statistics
// =====================================================================
void print_statistics(ScanStatistics *stats) {
    printf(COLOR_GREEN "\n╔═══════════════════════════════════════════════════════════════╗\n" COLOR_RESET);
    printf(COLOR_GREEN "║                    SCAN STATISTICS SUMMARY                    ║\n" COLOR_RESET);
    printf(COLOR_GREEN "╠═══════════════════════════════════════════════════════════════╣\n" COLOR_RESET);
    printf(COLOR_GREEN "║ Total Logs Processed:     %-35d ║\n" COLOR_RESET, stats->total_logs_processed);
    printf(COLOR_GREEN "║ Failed Login Attempts:    %-35d ║\n" COLOR_RESET, stats->total_failed_attempts);
    printf(COLOR_GREEN "║ Successful Logins:        %-35d ║\n" COLOR_RESET, stats->total_successful_logins);
    printf(COLOR_GREEN "║ Total Alerts Generated:   %-35d ║\n" COLOR_RESET, stats->alerts_generated);
    printf(COLOR_GREEN "║   - Critical Alerts:      %-35d ║\n" COLOR_RESET, stats->critical_alerts);
    printf(COLOR_GREEN "║   - High Alerts:          %-35d ║\n" COLOR_RESET, stats->high_alerts);
    printf(COLOR_GREEN "║   - Medium Alerts:        %-35d ║\n" COLOR_RESET, stats->medium_alerts);
    printf(COLOR_GREEN "║ Scan Duration:            %-35.2f seconds ║\n" COLOR_RESET, 
           difftime(stats->scan_end, stats->scan_start));
    printf(COLOR_GREEN "╚═══════════════════════════════════════════════════════════════╝\n" COLOR_RESET);
}

// =====================================================================
// Print Banner
// =====================================================================
void print_banner() {
    printf("\n");
    printf(COLOR_CYAN "╔═══════════════════════════════════════════════════════════════╗\n" COLOR_RESET);
    printf(COLOR_CYAN "║                                                               ║\n" COLOR_RESET);
    printf(COLOR_CYAN "║          SOC BRUTE FORCE ATTACK DETECTION SYSTEM              ║\n" COLOR_RESET);
    printf(COLOR_CYAN "║                                                               ║\n" COLOR_RESET);
    printf(COLOR_CYAN "║  Simulating Security Operations Center (SOC) Analysis         ║\n" COLOR_RESET);
    printf(COLOR_CYAN "║  Detecting Authentication Brute Force Attacks                 ║\n" COLOR_RESET);
    printf(COLOR_CYAN "║                                                               ║\n" COLOR_RESET);
    printf(COLOR_CYAN "╚═══════════════════════════════════════════════════════════════╝\n" COLOR_RESET);
    printf("\n");
}

// =====================================================================
// Free Hash Table Memory
// =====================================================================
void free_hash_table(HashNode **hash_table) {
    for (int i = 0; i < MAX_HASH_SIZE; i++) {
        HashNode *current = hash_table[i];
        while (current != NULL) {
            HashNode *temp = current;
            current = current->next;
            free(temp);
        }
    }
}

// =====================================================================
// Main Function
// =====================================================================
int main(int argc, char *argv[]) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <auth_log_file>\n", argv[0]);
        return 1;
    }
    
    print_banner();
    
    // Initialize data structures
    HashNode *hash_table[MAX_HASH_SIZE];
    init_hash_table(hash_table);
    
    ScanStatistics stats = {0};
    stats.scan_start = time(NULL);
    
    // Open log file
    FILE *log_file = fopen(argv[1], "r");
    if (log_file == NULL) {
        fprintf(stderr, COLOR_RED "Error: Cannot open log file %s\n" COLOR_RESET, argv[1]);
        return 1;
    }
    
    // Open alert file
    FILE *alert_file = fopen("reports/security_alerts.txt", "w");
    if (alert_file == NULL) {
        fprintf(stderr, COLOR_RED "Error: Cannot create alert file\n" COLOR_RESET);
        fclose(log_file);
        return 1;
    }
    
    fprintf(alert_file, "SOC BRUTE FORCE DETECTION - SECURITY ALERTS\n");
    fprintf(alert_file, "Generated: %s\n", get_timestamp_string(time(NULL)));
    fprintf(alert_file, "================================================\n\n");
    
    printf(COLOR_GREEN "[+] Processing authentication logs...\n" COLOR_RESET);
    
    // Process log file
    char line[MAX_LINE_LENGTH];
    while (fgets(line, sizeof(line), log_file)) {
        stats.total_logs_processed++;
        
        char ip[MAX_IP_LENGTH] = "";
        char username[MAX_USERNAME_LENGTH] = "";
        bool is_failed;
        time_t timestamp;
        
        parse_log_line(line, ip, username, &is_failed, &timestamp);
        
        if (is_failed && strlen(ip) > 0) {
            stats.total_failed_attempts++;
            insert_or_update(hash_table, ip, username, timestamp);
        } else if (strstr(line, "Accepted password") != NULL) {
            stats.total_successful_logins++;
        }
        
        // Show progress
        if (stats.total_logs_processed % 100 == 0) {
            printf(COLOR_CYAN "\r[*] Processed %d log entries..." COLOR_RESET, stats.total_logs_processed);
            fflush(stdout);
        }
    }
    
    printf("\n" COLOR_GREEN "[+] Log processing complete!\n" COLOR_RESET);
    
    // Detect brute force patterns
    detect_brute_force(hash_table, alert_file);
    
    // Count alerts by severity
    for (int i = 0; i < MAX_HASH_SIZE; i++) {
        HashNode *current = hash_table[i];
        while (current != NULL) {
            if (current->attack.alerted) {
                stats.alerts_generated++;
                if (strcmp(current->attack.severity, "CRITICAL") == 0) {
                    stats.critical_alerts++;
                } else if (strcmp(current->attack.severity, "HIGH") == 0) {
                    stats.high_alerts++;
                } else {
                    stats.medium_alerts++;
                }
            }
            current = current->next;
        }
    }
    
    stats.scan_end = time(NULL);
    
    // Print statistics
    print_statistics(&stats);
    
    printf(COLOR_GREEN "\n[+] Security alerts saved to: reports/security_alerts.txt\n" COLOR_RESET);
    
    // Cleanup
    fclose(log_file);
    fclose(alert_file);
    free_hash_table(hash_table);
    
    return 0;
}
