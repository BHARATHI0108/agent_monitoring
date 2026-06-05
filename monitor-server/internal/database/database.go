package database

import (
	"database/sql"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "github.com/glebarez/go-sqlite"
)

// DB wraps the standard *sql.DB and tracks the driver type
type DB struct {
	*sql.DB
	Type string // "postgres" or "sqlite"
}

// Rebind translates PostgreSQL placeholders ($1, $2, etc.) to SQLite placeholders (?) if needed.
func (db *DB) Rebind(query string) string {
	if db.Type == "postgres" {
		return query
	}
	// For SQLite, replace $1, $2, ..., $10 with ?
	for i := 10; i >= 1; i-- {
		query = strings.ReplaceAll(query, fmt.Sprintf("$%d", i), "?")
	}
	return query
}

// InitDB initializes the database connection.
func InitDB() (*DB, error) {
	dbURL := os.Getenv("DATABASE_URL")
	var rawDB *sql.DB
	var dbType string
	var err error

	if dbURL != "" {
		log.Println("Connecting to PostgreSQL...")
		rawDB, err = sql.Open("pgx", dbURL)
		if err == nil {
			err = rawDB.Ping()
			if err == nil {
				dbType = "postgres"
				log.Println("Successfully connected to PostgreSQL database!")
			} else {
				log.Printf("PostgreSQL connection ping failed: %v. Falling back to SQLite...", err)
				rawDB.Close()
			}
		} else {
			log.Printf("Failed to open PostgreSQL connection: %v. Falling back to SQLite...", err)
		}
	}

	// Fallback to SQLite
	if dbType == "" {
		log.Println("Initializing SQLite fallback database (monitor.db)...")
		rawDB, err = sql.Open("sqlite", "monitor.db")
		if err != nil {
			return nil, fmt.Errorf("failed to open SQLite: %w", err)
		}
		if err = rawDB.Ping(); err != nil {
			return nil, fmt.Errorf("failed to ping SQLite: %w", err)
		}
		dbType = "sqlite"
		log.Println("Successfully initialized SQLite fallback database!")
	}

	db := &DB{
		DB:   rawDB,
		Type: dbType,
	}

	// Run auto migrations
	if err := db.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("migration failed: %w", err)
	}

	return db, nil
}

// migrate creates the necessary tables if they don't exist
func (db *DB) migrate() error {
	queries := []string{}

	if db.Type == "postgres" {
		// PostgreSQL migrations
		queries = []string{
			`CREATE TABLE IF NOT EXISTS devices (
				id VARCHAR(255) PRIMARY KEY,
				hostname VARCHAR(255) NOT NULL,
				ip VARCHAR(50) NOT NULL,
				os VARCHAR(50) NOT NULL,
				firewall_enabled BOOLEAN DEFAULT TRUE,
				registered_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
			);`,
			`CREATE TABLE IF NOT EXISTS security_alerts (
				id VARCHAR(255) PRIMARY KEY,
				device_id VARCHAR(255) NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
				alert_type VARCHAR(50) NOT NULL,
				message TEXT NOT NULL,
				severity VARCHAR(20) NOT NULL,
				status VARCHAR(20) DEFAULT 'ACTIVE',
				created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
			);`,
			`CREATE TABLE IF NOT EXISTS usb_activity (
				id SERIAL PRIMARY KEY,
				device_id VARCHAR(255) NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
				event_type VARCHAR(20) NOT NULL,
				device_name VARCHAR(255) NOT NULL,
				serial_number VARCHAR(255) NOT NULL,
				username VARCHAR(100) NOT NULL,
				timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
			);`,
			`CREATE TABLE IF NOT EXISTS audit_logs (
				id SERIAL PRIMARY KEY,
				device_id VARCHAR(255) NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
				action_type VARCHAR(50) NOT NULL,
				description TEXT NOT NULL,
				administrator VARCHAR(100) NOT NULL,
				timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
			);`,
		}
	} else {
		// SQLite migrations
		queries = []string{
			`CREATE TABLE IF NOT EXISTS devices (
				id TEXT PRIMARY KEY,
				hostname TEXT NOT NULL,
				ip TEXT NOT NULL,
				os TEXT NOT NULL,
				firewall_enabled BOOLEAN DEFAULT 1,
				registered_at DATETIME DEFAULT CURRENT_TIMESTAMP
			);`,
			`CREATE TABLE IF NOT EXISTS security_alerts (
				id TEXT PRIMARY KEY,
				device_id TEXT NOT NULL,
				alert_type TEXT NOT NULL,
				message TEXT NOT NULL,
				severity TEXT NOT NULL,
				status TEXT DEFAULT 'ACTIVE',
				created_at DATETIME DEFAULT CURRENT_TIMESTAMP
			);`,
			`CREATE TABLE IF NOT EXISTS usb_activity (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				device_id TEXT NOT NULL,
				event_type TEXT NOT NULL,
				device_name TEXT NOT NULL,
				serial_number TEXT NOT NULL,
				username TEXT NOT NULL,
				timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
			);`,
			`CREATE TABLE IF NOT EXISTS audit_logs (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				device_id TEXT NOT NULL,
				action_type TEXT NOT NULL,
				description TEXT NOT NULL,
				administrator TEXT NOT NULL,
				timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
			);`,
		}
	}

	log.Println("Running database migrations...")
	for i, query := range queries {
		log.Printf("Executing migration step %d...", i+1)
		_, err := db.Exec(query)
		if err != nil {
			return fmt.Errorf("migration step %d failed: %w", i+1, err)
		}
	}
	log.Println("Database migrations applied successfully!")
	return nil
}

// Structures & Models

type Device struct {
	ID              string    `json:"id"`
	Hostname        string    `json:"hostname"`
	IP              string    `json:"ip"`
	OS              string    `json:"os"`
	FirewallEnabled bool      `json:"firewall_enabled"`
	RegisteredAt    time.Time `json:"registered_at"`
}

type SecurityAlert struct {
	ID        string    `json:"id"`
	DeviceID  string    `json:"device_id"`
	Hostname  string    `json:"hostname"` // Helper field for Dashboard representation
	Type      string    `json:"type"`      // "FIREWALL", "PROCESS", "USB"
	Message   string    `json:"message"`
	Severity  string    `json:"severity"`  // "CRITICAL", "WARNING", "INFO"
	Status    string    `json:"status"`    // "ACTIVE", "RESOLVED", "IGNORED"
	CreatedAt time.Time `json:"created_at"`
}

type USBActivity struct {
	ID           int       `json:"id"`
	DeviceID     string    `json:"device_id"`
	Hostname     string    `json:"hostname"` // Helper field
	EventType    string    `json:"event_type"`
	DeviceName   string    `json:"device_name"`
	SerialNumber string    `json:"serial_number"`
	Username     string    `json:"username"`
	Timestamp    time.Time `json:"timestamp"`
}

type AuditLog struct {
	ID            int       `json:"id"`
	DeviceID      string    `json:"device_id"`
	Hostname      string    `json:"hostname"` // Helper field
	ActionType    string    `json:"action_type"`
	Description   string    `json:"description"`
	Administrator string    `json:"administrator"`
	Timestamp     time.Time `json:"timestamp"`
}

// -------------------------------------------------------------
// Database Operations Implementation
// -------------------------------------------------------------

// RegisterDevice inserts a new device or retrieves it if already exists
func (db *DB) RegisterDevice(dev *Device) error {
	query := `
	INSERT INTO devices (id, hostname, ip, os, firewall_enabled, registered_at)
	VALUES ($1, $2, $3, $4, $5, $6)
	`
	_, err := db.Exec(db.Rebind(query), dev.ID, dev.Hostname, dev.IP, dev.OS, dev.FirewallEnabled, dev.RegisteredAt)
	return err
}

// DeviceExists checks if a device with a given ID exists in the database
func (db *DB) DeviceExists(id string) (bool, error) {
	query := `SELECT EXISTS(SELECT 1 FROM devices WHERE id = $1)`
	var exists bool
	err := db.QueryRow(db.Rebind(query), id).Scan(&exists)
	return exists, err
}

// UpdateDeviceFirewall updates the firewall status of a device
func (db *DB) UpdateDeviceFirewall(id string, enabled bool) error {
	query := `UPDATE devices SET firewall_enabled = $1 WHERE id = $2`
	_, err := db.Exec(db.Rebind(query), enabled, id)
	return err
}

// ListDevices returns all registered devices
func (db *DB) ListDevices() ([]Device, error) {
	query := `SELECT id, hostname, ip, os, firewall_enabled, registered_at FROM devices ORDER BY registered_at DESC`
	rows, err := db.Query(db.Rebind(query))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var devices []Device
	for rows.Next() {
		var dev Device
		if err := rows.Scan(&dev.ID, &dev.Hostname, &dev.IP, &dev.OS, &dev.FirewallEnabled, &dev.RegisteredAt); err != nil {
			return nil, err
		}
		devices = append(devices, dev)
	}
	return devices, nil
}

// LogSecurityAlert logs a new security alert
func (db *DB) LogSecurityAlert(alert *SecurityAlert) error {
	query := `
	INSERT INTO security_alerts (id, device_id, alert_type, message, severity, status, created_at)
	VALUES ($1, $2, $3, $4, $5, $6, $7)
	`
	_, err := db.Exec(db.Rebind(query), alert.ID, alert.DeviceID, alert.Type, alert.Message, alert.Severity, alert.Status, alert.CreatedAt)
	return err
}

// GetActiveAlertCountForDevice gets active alert count of a device by type
func (db *DB) GetActiveAlertCountForDevice(deviceID string, alertType string) (int, error) {
	query := `SELECT COUNT(*) FROM security_alerts WHERE device_id = $1 AND alert_type = $2 AND status = 'ACTIVE'`
	var count int
	err := db.QueryRow(db.Rebind(query), deviceID, alertType).Scan(&count)
	return count, err
}

// ResolveAlertsForDevice resolves all active alerts for a device of a given type and returns rows affected
func (db *DB) ResolveAlertsForDevice(deviceID string, alertType string) (int64, error) {
	query := `UPDATE security_alerts SET status = 'RESOLVED' WHERE device_id = $1 AND alert_type = $2 AND status = 'ACTIVE'`
	res, err := db.Exec(db.Rebind(query), deviceID, alertType)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ResolveAlert resolves a single security alert
func (db *DB) ResolveAlert(id string, status string) error {
	query := `UPDATE security_alerts SET status = $1 WHERE id = $2`
	_, err := db.Exec(db.Rebind(query), status, id)
	return err
}

// ListAlerts retrieves all security alerts (active first)
func (db *DB) ListAlerts() ([]SecurityAlert, error) {
	query := `
	SELECT a.id, a.device_id, d.hostname, a.alert_type, a.message, a.severity, a.status, a.created_at
	FROM security_alerts a
	JOIN devices d ON a.device_id = d.id
	ORDER BY CASE WHEN a.status = 'ACTIVE' THEN 0 ELSE 1 END, a.created_at DESC
	`
	rows, err := db.Query(db.Rebind(query))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var alerts []SecurityAlert
	for rows.Next() {
		var a SecurityAlert
		if err := rows.Scan(&a.ID, &a.DeviceID, &a.Hostname, &a.Type, &a.Message, &a.Severity, &a.Status, &a.CreatedAt); err != nil {
			return nil, err
		}
		alerts = append(alerts, a)
	}
	return alerts, nil
}

// LogUSBActivity logs a USB event
func (db *DB) LogUSBActivity(act *USBActivity) error {
	query := `
	INSERT INTO usb_activity (device_id, event_type, device_name, serial_number, username, timestamp)
	VALUES ($1, $2, $3, $4, $5, $6)
	`
	_, err := db.Exec(db.Rebind(query), act.DeviceID, act.EventType, act.DeviceName, act.SerialNumber, act.Username, act.Timestamp)
	return err
}

// ListUSBActivity retrieves USB activity logs
func (db *DB) ListUSBActivity() ([]USBActivity, error) {
	query := `
	SELECT u.id, u.device_id, d.hostname, u.event_type, u.device_name, u.serial_number, u.username, u.timestamp
	FROM usb_activity u
	JOIN devices d ON u.device_id = d.id
	ORDER BY u.timestamp DESC
	LIMIT 100
	`
	rows, err := db.Query(db.Rebind(query))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var activities []USBActivity
	for rows.Next() {
		var u USBActivity
		if err := rows.Scan(&u.ID, &u.DeviceID, &u.Hostname, &u.EventType, &u.DeviceName, &u.SerialNumber, &u.Username, &u.Timestamp); err != nil {
			return nil, err
		}
		activities = append(activities, u)
	}
	return activities, nil
}

// LogAudit logs an administrative action
func (db *DB) LogAudit(log *AuditLog) error {
	query := `
	INSERT INTO audit_logs (device_id, action_type, description, administrator, timestamp)
	VALUES ($1, $2, $3, $4, $5)
	`
	_, err := db.Exec(db.Rebind(query), log.DeviceID, log.ActionType, log.Description, log.Administrator, log.Timestamp)
	return err
}

// ListAuditLogs retrieves admin audit logs
func (db *DB) ListAuditLogs() ([]AuditLog, error) {
	query := `
	SELECT a.id, a.device_id, d.hostname, a.action_type, a.description, a.administrator, a.timestamp
	FROM audit_logs a
	JOIN devices d ON a.device_id = d.id
	ORDER BY a.timestamp DESC
	LIMIT 100
	`
	rows, err := db.Query(db.Rebind(query))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var logs []AuditLog
	for rows.Next() {
		var a AuditLog
		if err := rows.Scan(&a.ID, &a.DeviceID, &a.Hostname, &a.ActionType, &a.Description, &a.Administrator, &a.Timestamp); err != nil {
			return nil, err
		}
		logs = append(logs, a)
	}
	return logs, nil
}
