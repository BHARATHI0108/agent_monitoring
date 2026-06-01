package routes

import (
	"net/http"

	"monitor-server/internal/database"
	"monitor-server/internal/handlers"
	"monitor-server/internal/telemetry"
)

// SetupRoutes registers all HTTP handlers for APIs, WebSockets, and static dashboard serving
func SetupRoutes(db *database.DB, hub *telemetry.Hub) *http.ServeMux {
	mux := http.NewServeMux()

	// 1. Health Endpoint
	mux.HandleFunc("/health", handlers.HealthHandler)

	// 2. Device Registration and List endpoints
	deviceHandler := handlers.NewDeviceHandler(db)
	mux.HandleFunc("/api/register", deviceHandler.Register)
	mux.HandleFunc("/api/devices", deviceHandler.List)

	// 3. WebSocket Endpoint for real-time telemetry updates
	mux.HandleFunc("/ws", hub.ServeWS)

	// 4. Static Web Server for Dashboard UI
	// Serve files from the "web" directory
	fileServer := http.FileServer(http.Dir("web"))
	mux.Handle("/", http.StripPrefix("/", fileServer))

	return mux
}
