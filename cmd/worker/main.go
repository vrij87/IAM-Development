package main

import (
	"context"
	"flag"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/org/identity-service/internal/config"
	"github.com/org/identity-service/internal/events"
	"github.com/org/identity-service/internal/outbox"
	"github.com/org/identity-service/internal/store/postgres"
	"github.com/org/identity-service/pkg/observability"
)

func main() {
	defaultCfgPath := os.Getenv("IAM_CONFIG_PATH")
	cfgPath := flag.String("config", defaultCfgPath, "path to YAML configuration file")
	flag.Parse()

	logger := observability.NewLogger()
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		logger.Error("worker failed to load configuration", "err", err)
		os.Exit(1)
	}
	if cfg.Database.DSN == "" {
		logger.Error("worker requires database.dsn")
		os.Exit(1)
	}

	pg, err := postgres.Open(cfg.Database.DSN, cfg.Database.MaxOpenConns, cfg.Database.MaxIdleConns, cfg.Database.ConnMaxLifetime)
	if err != nil {
		logger.Error("worker failed to connect to PostgreSQL", "err", err)
		os.Exit(1)
	}
	defer pg.Close()

	var pub events.Publisher
	if cfg.Kafka.Enabled {
		pub = events.NewKafkaPublisher(cfg.Kafka.Brokers, cfg.Kafka.Topic)
	} else {
		pub = events.NewLogPublisher(logger)
	}
	defer pub.Close()

	relay := outbox.NewRelay(pg, pub, logger, cfg.Kafka.BatchSize)
	relay.SetRetryPolicy(cfg.Kafka.LeaseDuration, cfg.Kafka.MaxAttempts)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		relay.Run(ctx, cfg.Kafka.RelayInterval)
	}()

	if cfg.Maintenance.SweepInterval > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ticker := time.NewTicker(cfg.Maintenance.SweepInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					cleanCtx, c := context.WithTimeout(ctx, 15*time.Second)
					if err := pg.CleanupExpiredRecords(cleanCtx, cfg.Maintenance.AttemptRetention); err != nil {
						logger.Warn("worker cleanup failed", "err", err)
					}
					c()
				}
			}
		}()
	}

	logger.Info("identity-worker started", "kafka_enabled", cfg.Kafka.Enabled, "topic", cfg.Kafka.Topic)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	logger.Info("identity-worker shutting down, draining active batches")
	cancel()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		logger.Info("identity-worker shutdown complete")
	case <-time.After(15 * time.Second):
		logger.Warn("identity-worker shutdown timed out waiting for active goroutines")
	}
}
