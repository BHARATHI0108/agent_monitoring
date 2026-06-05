package routes

import (
	"net/http"

	"monitor-server/internal/database"
	"monitor-server/internal/handlers"
	"monitor-server/internal/telemetry"
)

// SetupRoutes registers all HTTP handlers for APIs, WebSockets, and static dashboard serving
func SetupRoutes(db *database.DB, hub *telemetry.Hub, grpcServer *telemetry.GrpcServer) *http.ServeMux {
	mux := http.NewServeMux()

	// 1. Health Endpoint
	mux.HandleFunc("/health", handlers.HealthHandler)

	// 2. Device Registration and List endpoints
	deviceHandler := handlers.NewDeviceHandler(db)
	mux.HandleFunc("/api/register", deviceHandler.Register)
	mux.HandleFunc("/api/devices", deviceHandler.List)

	// 3. Security Enforcement endpoints [NEW]
	securityHandler := handlers.NewSecurityHandler(db, grpcServer)
	mux.HandleFunc("/api/alerts", securityHandler.GetAlerts)
	mux.HandleFunc("/api/usb", securityHandler.GetUSBActivity)
	mux.HandleFunc("/api/audits", securityHandler.GetAuditLogs)
	mux.HandleFunc("/api/remediate", securityHandler.Remediate)
	mux.HandleFunc("/api/settings", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			securityHandler.GetSettings(w, r)
		} else if r.Method == http.MethodPost {
			securityHandler.UpdateSettings(w, r)
		} else {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		}
	})

	// 4. WebSocket Endpoint for real-time telemetry and alerts
	mux.HandleFunc("/ws", hub.ServeWS)

	// 5. Static Web Server for Dashboard UI
	// Serve files from the "web" directory
	fileServer := http.FileServer(http.Dir("web"))
	mux.Handle("/", http.StripPrefix("/", fileServer))

	return mux
}
