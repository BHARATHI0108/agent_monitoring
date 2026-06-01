package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"runtime"
	"time"

	"monitor-server/internal/telemetry/pb"

	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/mem"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

const configFile = "agent.json"

// AgentConfig represents local agent configuration credentials
type AgentConfig struct {
	DeviceID string `json:"device_id"`
}

func main() {
	// Parse command line flags to allow remote monitoring
	serverHost := flag.String("server", "localhost", "IP address or hostname of the central Monitor Server")
	flag.Parse()

	log.Println("Starting Telemetry Monitoring Agent...")
	log.Printf("Configured to connect to central server: %s", *serverHost)

	serverHTTPURL := fmt.Sprintf("http://%s:8082", *serverHost)
	serverGRPCURL := fmt.Sprintf("%s:50051", *serverHost)

	// 1. Register or Load credentials
	deviceID, err := getOrCreateRegistration(serverHTTPURL)
	if err != nil {
		log.Fatalf("Agent registration failed: %v", err)
	}
	log.Printf("Agent authenticated with Device ID: %s", deviceID)

	// 2. Main gRPC Connection Loop (with automatic reconnects)
	for {
		log.Printf("Connecting to gRPC server at %s...", serverGRPCURL)
		conn, err := grpc.Dial(
			serverGRPCURL,
			grpc.WithTransportCredentials(insecure.NewCredentials()),
			grpc.WithBlock(),
		)
		if err != nil {
			log.Printf("Failed to connect to gRPC server: %v. Retrying in 5 seconds...", err)
			time.Sleep(5 * time.Second)
			continue
		}

		client := pb.NewTelemetryServiceClient(conn)
		err = runTelemetryStream(client, deviceID)
		if err != nil {
			log.Printf("Telemetry stream error: %v. Reconnecting in 5 seconds...", err)
		}

		conn.Close()
		time.Sleep(5 * time.Second)
	}
}

// runTelemetryStream starts sending metrics at regular intervals
func runTelemetryStream(client pb.TelemetryServiceClient, deviceID string) error {
	stream, err := client.StreamTelemetry(context.Background())
	if err != nil {
		return err
	}
	defer stream.CloseSend()

	log.Println("gRPC Telemetry stream opened successfully! Streaming metrics every 2 seconds...")

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		cpuUsage := getCPUUsage()
		ramUsage := getRAMUsage()
		timestamp := time.Now().Unix()

		data := &pb.TelemetryData{
			DeviceToken: deviceID,
			CpuUsage:    cpuUsage,
			RamUsage:    ramUsage,
			Timestamp:   timestamp,
		}

		err = stream.Send(data)
		if err != nil {
			return err
		}

		log.Printf("[Telemetry Stream] Sent metrics -> CPU: %.1f%% | RAM: %.1f%%", cpuUsage, ramUsage)
	}

	return nil
}

// Registration functions

func getOrCreateRegistration(serverHTTPURL string) (string, error) {
	// Try loading existing configuration
	if _, err := os.Stat(configFile); err == nil {
		file, err := os.Open(configFile)
		if err == nil {
			defer file.Close()
			var config AgentConfig
			if err := json.NewDecoder(file).Decode(&config); err == nil && config.DeviceID != "" {
				return config.DeviceID, nil
			}
		}
	}

	// Register a new device
	log.Println("Device token not found locally. Registering device with Monitor Server...")
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "unknown-host"
	}
	ipAddress := getLocalIP()
	osType := runtime.GOOS

	payload := map[string]string{
		"hostname": hostname,
		"ip":       ipAddress,
		"os":       osType,
	}

	jsonPayload, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}

	resp, err := http.Post(
		fmt.Sprintf("%s/api/register", serverHTTPURL),
		"application/json",
		bytes.NewBuffer(jsonPayload),
	)
	if err != nil {
		return "", fmt.Errorf("could not connect to registration server: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("registration rejected with status %d: %s", resp.StatusCode, string(body))
	}

	var regResp struct {
		DeviceID string `json:"device_id"`
		Status   string `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&regResp); err != nil {
		return "", err
	}

	// Save to config file
	config := AgentConfig{DeviceID: regResp.DeviceID}
	configFile, err := os.Create(configFile)
	if err == nil {
		defer configFile.Close()
		json.NewEncoder(configFile).Encode(config)
	}

	log.Println("Device registration complete! Configuration cached locally.")
	return regResp.DeviceID, nil
}

// Metric Gathers

func getCPUUsage() float32 {
	percentages, err := cpu.Percent(0, false)
	if err != nil || len(percentages) == 0 {
		return 0.0
	}
	return float32(percentages[0])
}

func getRAMUsage() float32 {
	v, err := mem.VirtualMemory()
	if err != nil {
		return 0.0
	}
	return float32(v.UsedPercent)
}

func getLocalIP() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "127.0.0.1"
	}
	for _, address := range addrs {
		if ipnet, ok := address.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
			if ipnet.IP.To4() != nil {
				return ipnet.IP.String()
			}
		}
	}
	return "127.0.0.1"
}
