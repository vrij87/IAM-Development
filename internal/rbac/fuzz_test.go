package rbac

import (
	"encoding/json"
	"testing"

	"github.com/org/identity-service/internal/identity"
)

func FuzzABACCondition(f *testing.F) {
	f.Add(`{"all":[{"field":"subject.department","op":"eq","value":"finance"},{"field":"environment.ip","op":"cidr","value":"10.0.0.0/8"}]}`, "finance", "10.1.2.3", 50.0)
	f.Add(`{"not":{"field":"resource.owner","op":"eq","value_from":"subject.id"}}`, "hr", "192.168.1.1", 0.0)
	f.Add(`{"any":[{"field":"resource.amount","op":"lte","value":1000},{"field":"environment.mfa_verified","op":"exists","value":true}]}`, "ops", "127.0.0.1", 999.5)
	f.Add(`{invalid-json`, "", "", -1.0)

	f.Fuzz(func(t *testing.T, rawCondJSON, dept, ip string, amount float64) {
		var cond identity.ABACCondition
		if err := json.Unmarshal([]byte(rawCondJSON), &cond); err != nil {
			return
		}
		_ = ValidateABACCondition(cond)
		_ = EvaluateABACCondition(cond, ABACContext{
			Subject: map[string]any{
				"id":         "user-1",
				"department": dept,
			},
			Resource: map[string]any{
				"owner":  "user-1",
				"amount": amount,
			},
			Environment: map[string]any{
				"ip":           ip,
				"mfa_verified": true,
			},
		})
	})
}
