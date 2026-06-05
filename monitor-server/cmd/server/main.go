package main

import (
	"context"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"monitor-server/internal/database"
	"monitor-server/internal/routes"
	"monitor-server/internal/telemetry"
	"monitor-server/internal/telemetry/pb"

	"google.golang.org/grpc"
)

func main() {
	log.Println("Starting Server Monitoring System...")

	// 1. Initialize DB (PostgreSQL with SQLite fallback)
	db, err := database.InitDB()
	if err != nil {
		log.Fatalf("Database initialization failed: %v", err)
	}
	defer db.Close()

	// 2. Initialize and start WebSocket broadcast hub
	hub := telemetry.NewHub()
	go hub.Run()

	// 3. Start gRPC Server for Telemetry streaming
	grpcListener, err := net.Listen("tcp", ":50051")
	if err != nil {
		log.Fatalf("Failed to listen on gRPC port 50051: %v", err)
	}

	grpcServer := grpc.NewServer()
	telemetryGrpc := telemetry.NewGrpcServer(db, hub)
	pb.RegisterSecurityServiceServer(grpcServer, telemetryGrpc)

	go func() {
		log.Println("gRPC Security Enforcement Server is running on port :50051")
		if err := grpcServer.Serve(grpcListener); err != nil {
			log.Printf("gRPC server error: %v", err)
		}
	}()

	// 4. Start HTTP REST & WebSocket Server
	mux := routes.SetupRoutes(db, hub, telemetryGrpc)
	httpServer := &http.Server{
		Addr:    ":8082",
		Handler: mux,
	}

	go func() {
		log.Println("HTTP REST API & Dashboard Server is running on port :8082")
		log.Println("Health API available at http://localhost:8082/health")
		log.Println("Dashboard available at http://localhost:8082/")
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("HTTP server error: %v", err)
		}
	}()

	// 5. Graceful Shutdown
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Println("Shutting down servers gracefully...")

	// Shutdown HTTP Server
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(ctx); err != nil {
		log.Printf("HTTP server forced to shutdown: %v", err)
	}

	// Shutdown gRPC Server
	grpcServer.GracefulStop()

	log.Println("Servers stopped. Goodbye!")
}
