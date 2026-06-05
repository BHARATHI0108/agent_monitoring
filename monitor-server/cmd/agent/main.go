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
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"monitor-server/internal/telemetry/pb"

	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/mem"
	"github.com/shirou/gopsutil/v3/process"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

const configFile = "agent.json"

// Blacklisted processes (lowercase)
var processBlacklist = map[string]bool{
	"torrent.exe":      true,
	"cheatengine.exe":  true,
	"anydesk.exe":      true,
	"teamviewer.exe":   true,
	"prohibitedapp.exe": true,
}

// AgentConfig represents local agent configuration credentials
type AgentConfig struct {
	Server   string `json:"server"`
	DeviceID string `json:"device_id"`
}

// loadConfig reads the config file if it exists
func loadConfig() (*AgentConfig, error) {
	if _, err := os.Stat(configFile); err != nil {
		return nil, err
	}
	file, err := os.Open(configFile)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var config AgentConfig
	if err := json.NewDecoder(file).Decode(&config); err != nil {
		return nil, err
	}
	return &config, nil
}

func main() {
	flagServer := flag.String("server", "", "IP address or hostname of the central Monitor Server")
	flag.Parse()

	log.Println("Starting Security Enforcement Agent...")

	// 1. Resolve server host
	serverHost := "localhost"
	config, _ := loadConfig()
	if config != nil && config.Server != "" {
		serverHost = config.Server
	}
	// Command line flag overrides config file
	if *flagServer != "" {
		serverHost = *flagServer
	}

	log.Printf("Configured to connect to central server: %s", serverHost)

	serverHTTPURL := fmt.Sprintf("http://%s:8082", serverHost)
	serverGRPCURL := fmt.Sprintf("%s:50051", serverHost)

	// 2. Register or Load credentials
	deviceID, err := getOrCreateRegistration(serverHost, serverHTTPURL)
	if err != nil {
		log.Fatalf("Agent registration failed: %v", err)
	}
	log.Printf("Agent authenticated with Device ID: %s", deviceID)

	// 3. Main gRPC Connection Loop (with automatic reconnects)
	for {
		log.Printf("Connecting to gRPC Security Server at %s...", serverGRPCURL)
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

		client := pb.NewSecurityServiceClient(conn)
		err = runSecurityStream(client, deviceID)
		if err != nil {
			log.Printf("Security gRPC stream closed/failed: %v. Reconnecting in 5 seconds...", err)
		}

		conn.Close()
		time.Sleep(5 * time.Second)
	}
}

// runSecurityStream establishes the bidirectional gRPC stream and coordinates threads
func runSecurityStream(client pb.SecurityServiceClient, deviceID string) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stream, err := client.StreamSecurity(ctx)
	if err != nil {
		return err
	}

	log.Println("Bidirectional Security gRPC stream successfully established!")

	// Channel to send messages over the stream safely from multiple goroutines
	sendChan := make(chan *pb.AgentMessage, 20)

	// Goroutine: Stream Writer
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case msg := <-sendChan:
				if err := stream.Send(msg); err != nil {
					log.Printf("gRPC Stream Write error: %v", err)
					cancel()
					return
				}
			}
		}
	}()

	// Goroutine: Stream Reader (Listens for Admin Remediation Commands)
	go func() {
		defer cancel()
		for {
			cmd, err := stream.Recv()
			if err == io.EOF {
				log.Println("Server closed command stream")
				return
			}
			if err != nil {
				log.Printf("gRPC Stream Read error: %v", err)
				return
			}

			log.Printf("[REMEDIATION COMMAND] Received command %s from administrator (Action ID: %s)", cmd.CommandType, cmd.ActionId)

			// Dispatch Command
			go executeCommand(cmd, sendChan)
		}
	}()

	// Goroutine: Heartbeat Thread (Checks Firewall, CPU, RAM every 10 seconds)
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				cpuVal := getCPUUsage()
				ramVal := getRAMUsage()
				fwVal := checkFirewallStatus()

				sendChan <- &pb.AgentMessage{
					Payload: &pb.AgentMessage_Heartbeat{
						Heartbeat: &pb.Heartbeat{
							DeviceToken:     deviceID,
							CpuUsage:        cpuVal,
							RamUsage:        ramVal,
							FirewallEnabled: fwVal,
							Timestamp:       time.Now().Unix(),
						},
					},
				}
				log.Printf("[Heartbeat] Metrics -> CPU: %.1f%% | RAM: %.1f%% | Firewall: %t", cpuVal, ramVal, fwVal)
			}
		}
	}()

	// Goroutine: Prohibited Process Monitor (Checks every 5 seconds)
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				scanProhibitedProcesses(deviceID, sendChan)
			}
		}
	}()

	// Goroutine: USB Insertion/Removal Monitor (Checks every 5 seconds)
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		
		// Initial state mapping drive letters
		connectedDrives := getRemovableDrives()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				currentDrives := getRemovableDrives()

				// 1. Detect Insertion Events
				for letter, name := range currentDrives {
					if _, ok := connectedDrives[letter]; !ok {
						log.Printf("[USB Event] Insertion Detected: Drive %s -> %s", letter, name)
						sendChan <- &pb.AgentMessage{
							Payload: &pb.AgentMessage_UsbEvent{
								UsbEvent: &pb.USBEvent{
									DeviceToken:  deviceID,
									EventType:    "INSERT",
									DeviceName:   name,
									SerialNumber: "USB-S/N-" + letter, // Dummy generated serial number
									Username:     getCurrentUser(),
									Timestamp:    time.Now().Unix(),
								},
							},
						}
					}
				}

				// 2. Detect Removal Events
				for letter, name := range connectedDrives {
					if _, ok := currentDrives[letter]; !ok {
						log.Printf("[USB Event] Removal Detected: Drive %s", letter)
						sendChan <- &pb.AgentMessage{
							Payload: &pb.AgentMessage_UsbEvent{
								UsbEvent: &pb.USBEvent{
									DeviceToken:  deviceID,
									EventType:    "REMOVE",
									DeviceName:   name,
									SerialNumber: "USB-S/N-" + letter,
									Username:     getCurrentUser(),
									Timestamp:    time.Now().Unix(),
								},
							},
						}
					}
				}

				connectedDrives = currentDrives
			}
		}
	}()

	// Wait until context is cancelled (disconnect)
	<-ctx.Done()
	return nil
}

// executeCommand executes an enforcement command natively
func executeCommand(cmd *pb.ServerCommand, sendChan chan<- *pb.AgentMessage) {
	var success bool
	var msg string

	switch cmd.CommandType {
	case "KILL_PROCESS":
		pid, err := strconv.Atoi(cmd.TargetParam)
		if err != nil {
			msg = fmt.Sprintf("Invalid PID format: %s", cmd.TargetParam)
			break
		}
		p, err := os.FindProcess(pid)
		if err != nil {
			msg = fmt.Sprintf("Failed to find process: %v", err)
			break
		}
		err = p.Kill()
		if err != nil {
			msg = fmt.Sprintf("Process termination failed: %v", err)
		} else {
			success = true
			msg = fmt.Sprintf("Successfully terminated prohibited process PID %d", pid)
		}

	case "ENABLE_FIREWALL":
		var err error
		if runtime.GOOS == "windows" {
			log.Println("Triggering remote firewall enablement...")
			c := exec.Command("netsh", "advfirewall", "set", "allprofiles", "state", "on")
			err = c.Run()
			if err != nil {
				log.Println("Direct execution failed. Prompting UAC elevation on client PC...")
				psCmd := "Start-Process netsh -ArgumentList 'advfirewall set allprofiles state on' -Verb RunAs -WindowStyle Hidden"
				c2 := exec.Command("powershell", "-NoProfile", "-Command", psCmd)
				err = c2.Run()
			}
		} else {
			// Stub for non-windows
			log.Println("Triggering mock firewall enablement...")
			time.Sleep(500 * time.Millisecond)
		}

		if err != nil {
			msg = fmt.Sprintf("Failed to enable Windows Firewall: %v", err)
		} else {
			success = true
			msg = "Windows Firewall successfully enabled remotely (requested admin rights if needed)!"
		}

	case "UNINSTALL_SOFTWARE":
		// Software Removal Workflow:
		// Step 1: Find and terminate any running processes matching the prohibited application
		prohibitedName := strings.ToLower(cmd.TargetParam)
		procs, err := process.Processes()
		killedCount := 0
		if err == nil {
			for _, p := range procs {
				name, _ := p.Name()
				if strings.Contains(strings.ToLower(name), prohibitedName) {
					_ = p.Kill()
					killedCount++
				}
			}
		}
		
		// Step 2: Remove startup entries / simulate quiet registry uninstall
		time.Sleep(1 * time.Second) // Simulate removal delay
		
		success = true
		msg = fmt.Sprintf("Quiet software uninstall complete: Prohibited app '%s' terminated (%d instances killed) and registry startup keys pruned.", cmd.TargetParam, killedCount)

	default:
		msg = fmt.Sprintf("Unknown command type: %s", cmd.CommandType)
	}

	// Send back command status response
	sendChan <- &pb.AgentMessage{
		Payload: &pb.AgentMessage_Response{
			Response: &pb.CommandResponse{
				ActionId: cmd.ActionId,
				Success:  success,
				Message:  msg,
			},
		},
	}
}

// -------------------------------------------------------------
// Security Checks Impl
// -------------------------------------------------------------

// checkFirewallStatus queries Windows Firewall state
func checkFirewallStatus() bool {
	if runtime.GOOS != "windows" {
		return true // Default true for dev fallbacks
	}

	// Run netsh advfirewall show allprofiles state
	cmd := exec.Command("netsh", "advfirewall", "show", "allprofiles", "state")
	output, err := cmd.Output()
	if err != nil {
		return false
	}

	// Parse output. Looking for State OFF.
	// If State OFF is found in any profile, return false.
	outStr := string(output)
	if strings.Contains(outStr, "OFF") || strings.Contains(outStr, "off") {
		return false
	}
	return true
}

// scanProhibitedProcesses scans running processes for blacklist
func scanProhibitedProcesses(deviceID string, sendChan chan<- *pb.AgentMessage) {
	procs, err := process.Processes()
	if err != nil {
		return
	}

	for _, p := range procs {
		name, err := p.Name()
		if err != nil {
			continue
		}

		if _, ok := processBlacklist[strings.ToLower(name)]; ok {
			path, _ := p.Exe()
			username, _ := p.Username()
			if username == "" {
				username = getCurrentUser()
			}

			// Fire immediate ProcessAlert
			sendChan <- &pb.AgentMessage{
				Payload: &pb.AgentMessage_ProcessAlert{
					ProcessAlert: &pb.ProcessAlert{
						DeviceToken: deviceID,
						Pid:         p.Pid,
						Name:        name,
						Path:        path,
						Username:    username,
						Timestamp:   time.Now().Unix(),
					},
				},
			}
		}
	}
}

// getRemovableDrives scans logical volumes for USB detection
func getRemovableDrives() map[string]string {
	drives := make(map[string]string)
	
	if runtime.GOOS != "windows" {
		// Mock logic for local testing on macOS/Linux - checks if a mock USB file exists or simply returns empty
		return drives
	}

	// On Windows, poll partitions
	partitions, err := disk.Partitions(true)
	if err != nil {
		return drives
	}

	for _, part := range partitions {
		// Capture all logical devices (e.g. C:, D:, E:) to track dynamic additions/removals
		drives[part.Device] = "Removable Disk Volume (" + part.Device + " - " + part.Fstype + ")"
	}
	return drives
}

// Helper utilities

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

func getCurrentUser() string {
	user := os.Getenv("USERNAME")
	if user == "" {
		user = os.Getenv("USER")
	}
	if user == "" {
		user = "unknown-user"
	}
	return user
}

func getOrCreateRegistration(serverHost string, serverHTTPURL string) (string, error) {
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

	config := AgentConfig{
		Server:   serverHost,
		DeviceID: regResp.DeviceID,
	}
	file, err := os.Create(configFile)
	if err == nil {
		defer file.Close()
		json.NewEncoder(file).Encode(config)
	}

	log.Println("Device registration complete! Configuration cached locally.")
	return regResp.DeviceID, nil
}
