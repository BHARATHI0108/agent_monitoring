package handlers

import (
	"encoding/json"
	"net/http"
)

// HealthResponse represents the health API response
type HealthResponse struct {
	Status string `json:"status"`
}

// HealthHandler returns the health of the application
func HealthHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(HealthResponse{Status: "healthy"})
}
