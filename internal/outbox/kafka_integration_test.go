package outbox_test

import (
	"context"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/org/identity-service/internal/events"
	"github.com/org/identity-service/internal/outbox"
	"github.com/org/identity-service/internal/store/memory"
)

func TestOutboxRelay_KafkaRedpandaIntegration(t *testing.T) {
	rawBrokers := strings.TrimSpace(os.Getenv("IAM_TEST_KAFKA_BROKERS"))
	if rawBrokers == "" {
		t.Skip("IAM_TEST_KAFKA_BROKERS not set")
	}
	brokers := strings.Split(rawBrokers, ",")
	topic := os.Getenv("IAM_TEST_KAFKA_TOPIC")
	if topic == "" {
		topic = "iam.events.test"
	}

	pub := events.NewKafkaPublisher(brokers, topic)
	defer pub.Close()

	st := memory.NewStore()
	ev := events.NewEvent(events.EventAuditAnchored, "anchor-test-1", map[string]any{
		"head_entry_hash": "abc123",
	})
	if err := st.InsertOutboxEvent(context.Background(), ev); err != nil {
		t.Fatalf("InsertOutboxEvent: %v", err)
	}

	relay := outbox.NewRelay(st, pub, slog.Default(), 10)
	relay.SetRetryPolicy(5*time.Second, 3)

	n, err := relay.ProcessOnce(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("expected 1 outbox event published to Redpanda/Kafka, got n=%d err=%v", n, err)
	}
}
