package telemetry

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"sync"
	"time"

	"monitor-server/internal/database"
	"monitor-server/internal/telemetry/pb"

	"github.com/google/uuid"
)

// GrpcServer implements the pb.SecurityServiceServer interface
type GrpcServer struct {
	pb.UnimplementedSecurityServiceServer
	DB                    *database.DB
	Hub                   *Hub
	activeStreams         map[string]pb.SecurityService_StreamSecurityServer
	mu                    sync.Mutex
	AutoRemediateFirewall bool // [NEW] Track global auto-remediation setting
}

// NewGrpcServer creates a new GrpcServer instance
func NewGrpcServer(db *database.DB, hub *Hub) *GrpcServer {
	return &GrpcServer{
		DB:                    db,
		Hub:                   hub,
		activeStreams:         make(map[string]pb.SecurityService_StreamSecurityServer),
		AutoRemediateFirewall: true, // Enabled by default
	}
}

// StreamSecurity manages a bidirectional real-time security stream with an agent
func (s *GrpcServer) StreamSecurity(stream pb.SecurityService_StreamSecurityServer) error {
	log.Println("New bidirectional security gRPC stream connection initiated")
	var authenticatedDeviceID string

	defer func() {
		if authenticatedDeviceID != "" {
			s.mu.Lock()
			delete(s.activeStreams, authenticatedDeviceID)
			s.mu.Unlock()
			log.Printf("Security gRPC stream closed for Device: %s", authenticatedDeviceID)
		}
	}()

	for {
		msg, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}

		// Handle payload variants
		switch payload := msg.Payload.(type) {

		case *pb.AgentMessage_Heartbeat:
			hb := payload.Heartbeat
			authenticatedDeviceID = hb.DeviceToken

			// Lock and register active stream connection
			s.mu.Lock()
			s.activeStreams[hb.DeviceToken] = stream
			s.mu.Unlock()

			// 1. Verify device exists
			exists, err := s.DB.DeviceExists(hb.DeviceToken)
			if err != nil || !exists {
				log.Printf("Rejected telemetry heartbeat from unregistered device token: %s", hb.DeviceToken)
				continue
			}

			// 2. Update firewall status in DB
			err = s.DB.UpdateDeviceFirewall(hb.DeviceToken, hb.FirewallEnabled)
			if err != nil {
				log.Printf("Failed to update firewall status in DB: %v", err)
			}

			// 3. Auto-Trigger Firewall Security Alerts & Auto-Remediation
			if !hb.FirewallEnabled {
				// Check if an active firewall alert already exists
				count, _ := s.DB.GetActiveAlertCountForDevice(hb.DeviceToken, "FIREWALL")
				var alert *database.SecurityAlert
				if count == 0 {
					alertID := uuid.New().String()
					alert = &database.SecurityAlert{
						ID:        alertID,
						DeviceID:  hb.DeviceToken,
						Type:      "FIREWALL",
						Message:   "Windows Firewall is DISABLED! The device is vulnerable.",
						Severity:  "CRITICAL",
						Status:    "ACTIVE",
						CreatedAt: time.Now(),
					}
					if err := s.DB.LogSecurityAlert(alert); err == nil {
						log.Printf("Fired Firewall ALERT for device %s", hb.DeviceToken)
						// Fetch hostname for dashboard display
						devices, _ := s.DB.ListDevices()
						for _, d := range devices {
							if d.ID == hb.DeviceToken {
								alert.Hostname = d.Hostname
								break
							}
						}
						// Broadcast alert to WebSockets
						s.broadcastWS("alert", alert)
					}
				}

				// If Auto-Remediation is enabled, forcibly push firewall ON
				if s.AutoRemediateFirewall {
					log.Printf("[AUTO-REMEDIATION] Forcing Firewall ON for device: %s", hb.DeviceToken)
					actionID := uuid.New().String()
					grpcCmd := &pb.ServerCommand{
						ActionId:    actionID,
						CommandType: "ENABLE_FIREWALL",
						TargetParam: "",
					}

					if errCmd := s.SendCommand(hb.DeviceToken, grpcCmd); errCmd == nil {
						// Log enforcement action in audit log
						audit := &database.AuditLog{
							DeviceID:      hb.DeviceToken,
							ActionType:    "AUTO_ENABLE_FIREWALL",
							Description:   "System auto-enforcement: Forcibly enabled Windows Firewall remotely.",
							Administrator: "SYSTEM (Auto-Remediation)",
							Timestamp:     time.Now(),
						}
						_ = s.DB.LogAudit(audit)

						// Fetch hostname for UI
						devices, _ := s.DB.ListDevices()
						for _, d := range devices {
							if d.ID == hb.DeviceToken {
								audit.Hostname = d.Hostname
								break
							}
						}
						// Broadcast audit event
						s.broadcastWS("audit", audit)

						// Automatically mark firewall alert as RESOLVED
						if alert != nil {
							_ = s.DB.ResolveAlert(alert.ID, "RESOLVED")
							s.broadcastWS("alert_resolved", map[string]interface{}{
								"device_id": hb.DeviceToken,
								"alert_id":  alert.ID,
								"status":    "RESOLVED",
							})
						} else {
							_, _ = s.DB.ResolveAlertsForDevice(hb.DeviceToken, "FIREWALL")
							s.broadcastWS("alert_resolved", map[string]interface{}{
								"device_id":  hb.DeviceToken,
								"alert_type": "FIREWALL",
							})
						}
					} else {
						log.Printf("[AUTO-REMEDIATION] Failed to dispatch gRPC enable command to %s: %v", hb.DeviceToken, errCmd)
					}
				}
			} else {
				// Auto-resolve firewall alert if it was resolved locally
				rows, err := s.DB.ResolveAlertsForDevice(hb.DeviceToken, "FIREWALL")
				if err == nil && rows > 0 {
					s.broadcastWS("alert_resolved", map[string]interface{}{
						"device_id":  hb.DeviceToken,
						"alert_type": "FIREWALL",
					})
				}
			}

			// 4. Broadcast live metrics over WebSocket
			s.broadcastWS("telemetry", map[string]interface{}{
				"device_id":        hb.DeviceToken,
				"cpu_usage":        hb.CpuUsage,
				"ram_usage":        hb.RamUsage,
				"firewall_enabled": hb.FirewallEnabled,
				"timestamp":        hb.Timestamp,
			})

		case *pb.AgentMessage_UsbEvent:
			usb := payload.UsbEvent
			log.Printf("USB event received from %s: %s -> Name: %s", usb.DeviceToken, usb.EventType, usb.DeviceName)

			activity := &database.USBActivity{
				DeviceID:     usb.DeviceToken,
				EventType:    usb.EventType,
				DeviceName:   usb.DeviceName,
				SerialNumber: usb.SerialNumber,
				Username:     usb.Username,
				Timestamp:    time.Unix(usb.Timestamp, 0),
			}

			// Log in DB
			if err := s.DB.LogUSBActivity(activity); err != nil {
				log.Printf("Failed to log USB activity to DB: %v", err)
			}

			// Fill hostname for UI display
			devices, _ := s.DB.ListDevices()
			for _, d := range devices {
				if d.ID == usb.DeviceToken {
					activity.Hostname = d.Hostname
					break
				}
			}

			// Broadcast USB event over WebSockets
			s.broadcastWS("usb", activity)

			// Fire warning alert if USB is inserted
			if usb.EventType == "INSERT" {
				alertID := uuid.New().String()
				alert := &database.SecurityAlert{
					ID:        alertID,
					DeviceID:  usb.DeviceToken,
					Hostname:  activity.Hostname,
					Type:      "USB",
					Message:   fmt.Sprintf("USB Storage Insertion: %s (S/N: %s) by user %s", usb.DeviceName, usb.SerialNumber, usb.Username),
					Severity:  "WARNING",
					Status:    "ACTIVE",
					CreatedAt: time.Now(),
				}
				s.DB.LogSecurityAlert(alert)
				s.broadcastWS("alert", alert)
			}

		case *pb.AgentMessage_ProcessAlert:
			proc := payload.ProcessAlert
			log.Printf("CRITICAL: Prohibited process %s (PID: %d) running on %s", proc.Name, proc.Pid, proc.DeviceToken)

			// Log a critical process alert in security_alerts
			alertID := uuid.New().String()
			alert := &database.SecurityAlert{
				ID:        alertID,
				DeviceID:  proc.DeviceToken,
				Type:      "PROCESS",
				Message:   fmt.Sprintf("Prohibited application detected running: %s (PID: %d) by user %s", proc.Name, proc.Pid, proc.Username),
				Severity:  "CRITICAL",
				Status:    "ACTIVE",
				CreatedAt: time.Now(),
			}

			if err := s.DB.LogSecurityAlert(alert); err == nil {
				devices, _ := s.DB.ListDevices()
				for _, d := range devices {
					if d.ID == proc.DeviceToken {
						alert.Hostname = d.Hostname
						break
					}
				}
				s.broadcastWS("alert", alert)
			}

		case *pb.AgentMessage_Response:
			resp := payload.Response
			log.Printf("Remediation execution response from agent: Action ID: %s | Success: %t | Message: %s", resp.ActionId, resp.Success, resp.Message)
			// Broadcast response to UI
			s.broadcastWS("command_response", map[string]interface{}{
				"action_id": resp.ActionId,
				"success":   resp.Success,
				"message":   resp.Message,
			})
		}
	}
}

// SendCommand dispatches a remote command down the active gRPC stream to the specified agent
func (s *GrpcServer) SendCommand(deviceID string, cmd *pb.ServerCommand) error {
	s.mu.Lock()
	stream, ok := s.activeStreams[deviceID]
	s.mu.Unlock()

	if !ok {
		return fmt.Errorf("device %s is offline or stream is not connected", deviceID)
	}

	return stream.Send(cmd)
}

// Helper: marshal and broadcast JSON WebSocket messages
func (s *GrpcServer) broadcastWS(msgType string, data interface{}) {
	payload := map[string]interface{}{
		"type": msgType,
		"data": data,
	}
	bytes, err := json.Marshal(payload)
	if err == nil {
		s.Hub.Broadcast(bytes)
	}
}
