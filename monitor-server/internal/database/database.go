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
	// We replace in descending order to avoid partial replacement of double-digit parameters (e.g. $10 -> ?0)
	for i := 10; i >= 1; i-- {
		query = strings.ReplaceAll(query, fmt.Sprintf("$%d", i), "?")
	}
	return query
}

// InitDB initializes the database connection.
// It tries to connect to PostgreSQL if DATABASE_URL is set, otherwise falls back to SQLite.
func InitDB() (*DB, error) {
	dbURL := os.Getenv("DATABASE_URL")
	var rawDB *sql.DB
	var dbType string
	var err error

	if dbURL != "" {
		log.Println("Connecting to PostgreSQL...")
		rawDB, err = sql.Open("pgx", dbURL)
		if err == nil {
			// Test the connection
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
	var query string
	if db.Type == "postgres" {
		query = `
		CREATE TABLE IF NOT EXISTS devices (
			id VARCHAR(255) PRIMARY KEY,
			hostname VARCHAR(255) NOT NULL,
			ip VARCHAR(50) NOT NULL,
			os VARCHAR(50) NOT NULL,
			registered_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
		);
		`
	} else {
		// SQLite compatible query
		query = `
		CREATE TABLE IF NOT EXISTS devices (
			id TEXT PRIMARY KEY,
			hostname TEXT NOT NULL,
			ip TEXT NOT NULL,
			os TEXT NOT NULL,
			registered_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);
		`
	}

	log.Println("Running database migrations...")
	_, err := db.Exec(query)
	if err != nil {
		return err
	}
	log.Println("Database migrations applied successfully!")
	return nil
}

// Device DB Operations

type Device struct {
	ID           string    `json:"id"`
	Hostname     string    `json:"hostname"`
	IP           string    `json:"ip"`
	OS           string    `json:"os"`
	RegisteredAt time.Time `json:"registered_at"`
}

// RegisterDevice inserts a new device or retrieves it if already exists
func (db *DB) RegisterDevice(dev *Device) error {
	query := `
	INSERT INTO devices (id, hostname, ip, os, registered_at)
	VALUES ($1, $2, $3, $4, $5)
	`
	_, err := db.Exec(db.Rebind(query), dev.ID, dev.Hostname, dev.IP, dev.OS, dev.RegisteredAt)
	return err
}

// DeviceExists checks if a device with a given ID exists in the database
func (db *DB) DeviceExists(id string) (bool, error) {
	query := `SELECT EXISTS(SELECT 1 FROM devices WHERE id = $1)`
	var exists bool
	err := db.QueryRow(db.Rebind(query), id).Scan(&exists)
	return exists, err
}

// ListDevices returns all registered devices
func (db *DB) ListDevices() ([]Device, error) {
	query := `SELECT id, hostname, ip, os, registered_at FROM devices ORDER BY registered_at DESC`
	rows, err := db.Query(db.Rebind(query))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var devices []Device
	for rows.Next() {
		var dev Device
		var regAt time.Time
		if err := rows.Scan(&dev.ID, &dev.Hostname, &dev.IP, &dev.OS, &regAt); err != nil {
			return nil, err
		}
		dev.RegisteredAt = regAt
		devices = append(devices, dev)
	}
	return devices, nil
}
