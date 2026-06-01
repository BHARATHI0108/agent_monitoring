package handlers

import (
	"encoding/json"
	"log"
	"net/http"
	"time"

	"monitor-server/internal/database"

	"github.com/google/uuid"
)

// DeviceHandler handles HTTP requests related to devices
type DeviceHandler struct {
	DB *database.DB
}

// RegisterRequest represents the JSON body of a device registration request
type RegisterRequest struct {
	Hostname string `json:"hostname"`
	IP       string `json:"ip"`
	OS       string `json:"os"`
}

// RegisterResponse represents the JSON body of a registration success response
type RegisterResponse struct {
	DeviceID string `json:"device_id"`
	Status   string `json:"status"`
}

// NewDeviceHandler creates a new DeviceHandler instance
func NewDeviceHandler(db *database.DB) *DeviceHandler {
	return &DeviceHandler{DB: db}
}

// Register registers a new device
func (h *DeviceHandler) Register(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req RegisterRequest
	err := json.NewDecoder(r.Body).Decode(&req)
	if err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if req.Hostname == "" || req.IP == "" || req.OS == "" {
		http.Error(w, "Missing required fields (hostname, ip, os)", http.StatusBadRequest)
		return
	}

	// Generate a unique token/ID for the device
	deviceID := uuid.New().String()

	dev := &database.Device{
		ID:           deviceID,
		Hostname:     req.Hostname,
		IP:           req.IP,
		OS:           req.OS,
		RegisteredAt: time.Now(),
	}

	err = h.DB.RegisterDevice(dev)
	if err != nil {
		log.Printf("Error registering device: %v", err)
		http.Error(w, "Database error", http.StatusInternalServerError)
		return
	}

	log.Printf("Successfully registered device: %s (%s, %s)", dev.Hostname, dev.OS, dev.IP)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(RegisterResponse{
		DeviceID: deviceID,
		Status:   "registered",
	})
}

// List returns a list of all registered devices
func (h *DeviceHandler) List(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	devices, err := h.DB.ListDevices()
	if err != nil {
		log.Printf("Error listing devices: %v", err)
		http.Error(w, "Database error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(devices)
}
