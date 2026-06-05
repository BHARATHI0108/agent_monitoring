package handlers

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"

	"monitor-server/internal/database"
	"monitor-server/internal/telemetry"
	"monitor-server/internal/telemetry/pb"

	"github.com/google/uuid"
)

// SecurityHandler handles REST operations for security logs and remediation actions
type SecurityHandler struct {
	DB         *database.DB
	GrpcServer *telemetry.GrpcServer
}

// NewSecurityHandler creates a new SecurityHandler instance
func NewSecurityHandler(db *database.DB, grpcServer *telemetry.GrpcServer) *SecurityHandler {
	return &SecurityHandler{
		DB:         db,
		GrpcServer: grpcServer,
	}
}

// RemediateRequest represents the incoming JSON schema for administrative enforcement action
type RemediateRequest struct {
	DeviceID    string `json:"device_id"`
	AlertID     string `json:"alert_id"`
	CommandType string `json:"command_type"` // "KILL_PROCESS", "ENABLE_FIREWALL", "UNINSTALL_SOFTWARE", "IGNORE", "WARN"
	TargetParam string `json:"target_param"`  // PID, service name, app name, etc.
}

// Remediate handles remote remediation requests from the admin dashboard
func (h *SecurityHandler) Remediate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req RemediateRequest
	err := json.NewDecoder(r.Body).Decode(&req)
	if err != nil || req.DeviceID == "" || req.CommandType == "" {
		http.Error(w, "Invalid request body parameters", http.StatusBadRequest)
		return
	}

	actionID := uuid.New().String()
	adminUser := "Administrator" // Static placeholder for session admin

	log.Printf("Remediation request received: Command = %s | Target = %s | Device = %s", req.CommandType, req.TargetParam, req.DeviceID)

	// 1. Handle UI IGNORE request (Local DB operation)
	if req.CommandType == "IGNORE" {
		if req.AlertID != "" {
			err = h.DB.ResolveAlert(req.AlertID, "IGNORED")
			if err != nil {
				http.Error(w, "Failed to ignore alert", http.StatusInternalServerError)
				return
			}
			// Log audit event
			audit := &database.AuditLog{
				DeviceID:      req.DeviceID,
				ActionType:    "IGNORE_ALERT",
				Description:   fmt.Sprintf("Administrator ignored alert ID %s", req.AlertID),
				Administrator: adminUser,
				Timestamp:     time.Now(),
			}
			h.DB.LogAudit(audit)

			// Notify WebSocket clients
			h.broadcastWS("alert_resolved", map[string]interface{}{
				"device_id": req.DeviceID,
				"alert_id":  req.AlertID,
				"status":    "IGNORED",
			})
		}
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]string{"status": "ignored", "action_id": actionID})
		return
	}

	// 2. Log Admin Audit trail before dispatch
	auditDesc := fmt.Sprintf("Triggered %s on target %s", req.CommandType, req.TargetParam)
	audit := &database.AuditLog{
		DeviceID:      req.DeviceID,
		ActionType:    req.CommandType,
		Description:   auditDesc,
		Administrator: adminUser,
		Timestamp:     time.Now(),
	}
	_ = h.DB.LogAudit(audit)

	// 3. Dispatch gRPC ServerCommand
	grpcCmd := &pb.ServerCommand{
		ActionId:    actionID,
		CommandType: req.CommandType,
		TargetParam: req.TargetParam,
	}

	err = h.GrpcServer.SendCommand(req.DeviceID, grpcCmd)
	if err != nil {
		log.Printf("Enforcement failed to dispatch down gRPC stream: %v", err)
		http.Error(w, fmt.Sprintf("Failed to send command to device: %v. Is the agent online?", err), http.StatusBadRequest)
		return
	}

	// 4. If we successfully sent a remediation command and had an AlertID, auto-resolve it
	if req.AlertID != "" {
		_ = h.DB.ResolveAlert(req.AlertID, "RESOLVED")
		// Notify WebSocket clients
		h.broadcastWS("alert_resolved", map[string]interface{}{
			"device_id": req.DeviceID,
			"alert_id":  req.AlertID,
			"status":    "RESOLVED",
		})
	}

	// Broadcast the new audit log entry
	h.broadcastWS("audit", audit)

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":    "dispatched",
		"action_id": actionID,
		"message":   "Enforcement command successfully dispatched to endpoint agent",
	})
}

// GetAlerts returns a JSON list of all security alerts
func (h *SecurityHandler) GetAlerts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	alerts, err := h.DB.ListAlerts()
	if err != nil {
		http.Error(w, "Database error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(alerts)
}

// GetUSBActivity returns a JSON list of USB activity logs
func (h *SecurityHandler) GetUSBActivity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	usbLogs, err := h.DB.ListUSBActivity()
	if err != nil {
		http.Error(w, "Database error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(usbLogs)
}

// GetAuditLogs returns a JSON list of all administrative actions
func (h *SecurityHandler) GetAuditLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	auditLogs, err := h.DB.ListAuditLogs()
	if err != nil {
		http.Error(w, "Database error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(auditLogs)
}

// SettingsRequest represents the settings payload from dashboard
type SettingsRequest struct {
	AutoRemediateFirewall *bool `json:"auto_remediate_firewall"`
}

// GetSettings retrieves the current global security settings
func (h *SecurityHandler) GetSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"auto_remediate_firewall": h.GrpcServer.AutoRemediateFirewall,
	})
}

// UpdateSettings updates the global security settings
func (h *SecurityHandler) UpdateSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req SettingsRequest
	err := json.NewDecoder(r.Body).Decode(&req)
	if err != nil || req.AutoRemediateFirewall == nil {
		http.Error(w, "Invalid settings payload", http.StatusBadRequest)
		return
	}

	h.GrpcServer.AutoRemediateFirewall = *req.AutoRemediateFirewall
	log.Printf("[SETTINGS] Auto-Remediation updated: %t", h.GrpcServer.AutoRemediateFirewall)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":                  "success",
		"auto_remediate_firewall": h.GrpcServer.AutoRemediateFirewall,
	})
}

// Helper: broadcast message over WebSockets
func (h *SecurityHandler) broadcastWS(msgType string, data interface{}) {
	payload := map[string]interface{}{
		"type": msgType,
		"data": data,
	}
	bytes, err := json.Marshal(payload)
	if err == nil {
		h.GrpcServer.Hub.Broadcast(bytes)
	}
}
