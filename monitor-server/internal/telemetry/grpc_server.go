package telemetry

import (
	"encoding/json"
	"io"
	"log"
	"time"

	"monitor-server/internal/database"
	"monitor-server/internal/telemetry/pb"
)

// GrpcServer implements the pb.TelemetryServiceServer interface
type GrpcServer struct {
	pb.UnimplementedTelemetryServiceServer
	DB  *database.DB
	Hub *Hub
}

// NewGrpcServer creates a new GrpcServer instance
func NewGrpcServer(db *database.DB, hub *Hub) *GrpcServer {
	return &GrpcServer{
		DB:  db,
		Hub: hub,
	}
}

// StreamTelemetry receives a stream of CPU/RAM telemetry metrics from monitoring agents
func (s *GrpcServer) StreamTelemetry(stream pb.TelemetryService_StreamTelemetryServer) error {
	log.Println("New telemetry stream connection established")
	var lastDeviceToken string

	for {
		req, err := stream.Recv()
		if err == io.EOF {
			log.Printf("Stream closed by client (Device: %s)", lastDeviceToken)
			return stream.SendAndClose(&pb.TelemetryResponse{
				Success: true,
				Message: "Stream closed",
			})
		}
		if err != nil {
			log.Printf("Telemetry stream read error: %v", err)
			return err
		}

		lastDeviceToken = req.DeviceToken

		// 1. Verify device exists in the database
		exists, err := s.DB.DeviceExists(req.DeviceToken)
		if err != nil {
			log.Printf("Database validation failed for token %s: %v", req.DeviceToken, err)
			continue
		}

		if !exists {
			log.Printf("Rejected telemetry streaming: device token %s is unregistered", req.DeviceToken)
			// Send error/unauthorized response and close connection if desired
			continue
		}

		// 2. Broadcast telemetry metrics to the WebSocket hub in real-time
		// Format: device_id, cpu_usage, ram_usage, timestamp
		payload := map[string]interface{}{
			"device_id": req.DeviceToken,
			"cpu_usage": req.CpuUsage,
			"ram_usage": req.RamUsage,
			"timestamp": req.Timestamp,
			"received":  time.Now().Unix(),
		}

		jsonBytes, err := json.Marshal(payload)
		if err != nil {
			log.Printf("Failed to marshal telemetry payload: %v", err)
			continue
		}

		// Broadcast to all active browser dashboards
		s.Hub.Broadcast(jsonBytes)
	}
}
