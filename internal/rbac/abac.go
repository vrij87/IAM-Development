package rbac

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/org/identity-service/internal/identity"
)

// ABACContext holds runtime attributes for subject, resource, and environment evaluated against ABAC policies.
type ABACContext struct {
	Subject     map[string]any
	Resource    map[string]any
	Environment map[string]any
}

const maxABACDepth = 16

// ValidateABACCondition ensures a condition tree uses supported combinators, operators, and bounded nesting.
func ValidateABACCondition(c identity.ABACCondition) error {
	return validateABACConditionDepth(c, 0)
}

func validateABACConditionDepth(c identity.ABACCondition, depth int) error {
	if depth > maxABACDepth {
		return fmt.Errorf("%w: ABAC condition nesting exceeds max depth %d", identity.ErrValidation, maxABACDepth)
	}
	if len(c.All) == 0 && len(c.Any) == 0 && c.Not == nil && strings.TrimSpace(c.Field) == "" {
		return fmt.Errorf("%w: ABAC condition must specify all, any, not, or field", identity.ErrValidation)
	}
	for _, sub := range c.All {
		if err := validateABACConditionDepth(sub, depth+1); err != nil {
			return err
		}
	}
	for _, sub := range c.Any {
		if err := validateABACConditionDepth(sub, depth+1); err != nil {
			return err
		}
	}
	if c.Not != nil {
		if err := validateABACConditionDepth(*c.Not, depth+1); err != nil {
			return err
		}
	}
	if strings.TrimSpace(c.Field) != "" {
		switch strings.ToLower(strings.TrimSpace(c.Op)) {
		case "eq", "==", "neq", "!=", "in", "contains", "gt", ">", "gte", ">=", "lt", "<", "lte", "<=", "cidr", "exists":
		default:
			return fmt.Errorf("%w: unsupported ABAC operator %q", identity.ErrValidation, c.Op)
		}
	}
	return nil
}

// EvaluateABACCondition recursively evaluates an ABAC condition node against runtime attributes.
func EvaluateABACCondition(c identity.ABACCondition, actx ABACContext) bool {
	return evaluateABACConditionDepth(c, actx, 0)
}

func evaluateABACConditionDepth(c identity.ABACCondition, actx ABACContext, depth int) bool {
	if depth > maxABACDepth {
		return false
	}
	if len(c.All) > 0 {
		for _, sub := range c.All {
			if !evaluateABACConditionDepth(sub, actx, depth+1) {
				return false
			}
		}
		return true
	}
	if len(c.Any) > 0 {
		for _, sub := range c.Any {
			if evaluateABACConditionDepth(sub, actx, depth+1) {
				return true
			}
		}
		return false
	}
	if c.Not != nil {
		return !evaluateABACConditionDepth(*c.Not, actx, depth+1)
	}
	if strings.TrimSpace(c.Field) == "" {
		return false
	}

	lhs, exists := resolveABACField(c.Field, actx)
	op := strings.ToLower(strings.TrimSpace(c.Op))
	if op == "exists" {
		wantExists := true
		if b, ok := c.Value.(bool); ok {
			wantExists = b
		}
		nonEmpty := exists && lhs != nil && fmt.Sprint(lhs) != ""
		return nonEmpty == wantExists
	}
	if !exists || lhs == nil {
		return false
	}

	rhs := c.Value
	if strings.TrimSpace(c.ValueFrom) != "" {
		var ok bool
		rhs, ok = resolveABACField(c.ValueFrom, actx)
		if !ok || rhs == nil {
			return false
		}
	}

	switch op {
	case "eq", "==":
		return abacEqual(lhs, rhs)
	case "neq", "!=":
		return !abacEqual(lhs, rhs)
	case "in":
		return abacIn(lhs, rhs)
	case "contains":
		return abacContains(lhs, rhs)
	case "gt", ">":
		a, b, ok := abacNums(lhs, rhs)
		return ok && a > b
	case "gte", ">=":
		a, b, ok := abacNums(lhs, rhs)
		return ok && a >= b
	case "lt", "<":
		a, b, ok := abacNums(lhs, rhs)
		return ok && a < b
	case "lte", "<=":
		a, b, ok := abacNums(lhs, rhs)
		return ok && a <= b
	case "cidr":
		return abacCIDR(lhs, rhs)
	default:
		return false
	}
}

func resolveABACField(path string, actx ABACContext) (any, bool) {
	parts := strings.SplitN(strings.TrimSpace(path), ".", 2)
	if len(parts) != 2 {
		return nil, false
	}
	var source map[string]any
	switch strings.ToLower(parts[0]) {
	case "subject":
		source = actx.Subject
	case "resource":
		source = actx.Resource
	case "environment":
		source = actx.Environment
	default:
		return nil, false
	}
	if source == nil {
		return nil, false
	}
	v, ok := source[parts[1]]
	return v, ok
}

func abacEqual(a, b any) bool {
	if na, nb, ok := abacNums(a, b); ok {
		return na == nb
	}
	if ba, ok := a.(bool); ok {
		if bb, ok := b.(bool); ok {
			return ba == bb
		}
	}
	return fmt.Sprint(a) == fmt.Sprint(b)
}

func abacIn(needle, haystack any) bool {
	switch list := haystack.(type) {
	case []any:
		for _, item := range list {
			if abacEqual(needle, item) {
				return true
			}
		}
	case []string:
		s := fmt.Sprint(needle)
		for _, item := range list {
			if s == item {
				return true
			}
		}
	}
	return false
}

func abacContains(container, target any) bool {
	switch c := container.(type) {
	case string:
		return strings.Contains(c, fmt.Sprint(target))
	case []string:
		return abacIn(target, c)
	case []any:
		return abacIn(target, c)
	default:
		return false
	}
}

func abacNums(a, b any) (float64, float64, bool) {
	fa, ok1 := toFloat64(a)
	fb, ok2 := toFloat64(b)
	return fa, fb, ok1 && ok2
}

func toFloat64(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

func abacCIDR(ipVal, cidrVal any) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(fmt.Sprint(ipVal)))
	if err != nil {
		return false
	}
	switch c := cidrVal.(type) {
	case string:
		pfx, err := netip.ParsePrefix(strings.TrimSpace(c))
		return err == nil && pfx.Contains(addr)
	case []string:
		for _, raw := range c {
			if pfx, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil && pfx.Contains(addr) {
				return true
			}
		}
	case []any:
		for _, raw := range c {
			if pfx, err := netip.ParsePrefix(strings.TrimSpace(fmt.Sprint(raw))); err == nil && pfx.Contains(addr) {
				return true
			}
		}
	}
	return false
}
