package check

import (
	"fmt"
	"maps"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/baseline/internal/tz"
)

// SensitiveParam reports parameters whose values must never be displayed.
// The SNMP denylist can contain real community credentials.
func SensitiveParam(id, name string) bool {
	return id == "snmp.default_community" && name == "forbidden"
}

// ValidateParams checks the domain constraints on resolved policy overrides.
// The assessment engine checks declared names and types before this step.
func ValidateParams(id string, params map[string]any) error {
	if raw, ok := params["endpoints"]; ok {
		items, err := EndpointItems(raw, id == "ntp.servers")
		if err != nil {
			return err
		}
		if len(items) > 0 && listLen(params["servers"]) > 0 {
			return fmt.Errorf(errEndpointConflict, ErrParam)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(params)) {
		// A layer may switch from hosts to qualified endpoints, or vice
		// versa, by explicitly clearing the inherited alternative.
		switch name {
		case "servers", "endpoints":
			if listLen(params["servers"]) == 0 && listLen(params["endpoints"]) == 0 {
				return fmt.Errorf("%w: %s.%s: %s", ErrParam, id, name, paramEmptyList)
			}
		case "forbidden", "names":
			if listLen(params[name]) == 0 {
				return fmt.Errorf("%w: %s.%s: %s", ErrParam, id, name, paramEmptyList)
			}
		}
		if message := paramConstraint(name, params[name]); message != "" {
			return fmt.Errorf("%w: %s.%s: %s", ErrParam, id, name, message)
		}
	}
	return validateServerFloor(id, params)
}

// The validated lists are unique in the same identity used during assessment.
// Only a nonempty exclusive list is an upper bound. Other policies can meet
// the minimum with additional hosts outside the required set.
func validateServerFloor(id string, params map[string]any) error {
	if params["exclusive"] != true {
		return nil
	}
	n := listLen(params["servers"]) + listLen(params["endpoints"])
	minimum := serverMinimum(id)
	if raw, ok := params["min"]; ok {
		v, err := strconv.ParseFloat(fmt.Sprint(raw), 64)
		if err != nil {
			return fmt.Errorf("%w: %s.min: %s", ErrParam, id, paramCount)
		}
		minimum = int(v)
	}
	if n > 0 && n < minimum {
		return fmt.Errorf("%w: %s.min=%d, exclusive=true, count=%d", ErrServerMinimum, id, minimum, n)
	}
	return nil
}

func paramConstraint(name string, value any) string {
	s, _ := value.(string)
	switch name {
	case "deployment":
		switch s {
		case deploymentConsistent, deploymentRequired, deploymentOff:
		default:
			return paramDeployment
		}
	case "order":
		if !Order(s).Valid() {
			return paramOrder
		}
	case "offset":
		if _, ok := tz.ParseFormat(s); !ok {
			return paramOffset
		}
	case "min", "max_minutes":
		n, err := strconv.ParseFloat(fmt.Sprint(value), 64)
		if err != nil || n < 0 || n != math.Trunc(n) || n >= math.MaxInt {
			return paramCount
		}
		if name == "max_minutes" && (n == 0 || n > float64(math.MaxInt64/int64(time.Minute))) {
			return paramTimeout
		}
	case "protocol":
		if s != "" && s != "tacacs" && s != "radius" {
			return paramProtocol
		}
	case "method":
		switch strings.ToLower(s) {
		case "", "eap", "pap", "chap":
		default:
			return paramMethod
		}
	case "interface":
		if _, err := path.Match(s, ""); err != nil {
			return paramGlob
		}
	case "servers", "forbidden", "names", "exempt_interfaces", "exempt_descriptions", "exempt_vlans":
		return validateList(name, value)
	}
	return ""
}

func validateList(name string, value any) string {
	seen := map[string]bool{}
	validate := func(s string) string {
		if strings.TrimSpace(s) == "" {
			return paramEmptyItem
		}
		switch name {
		case "servers":
			host := strings.ToLower(strings.TrimSpace(s))
			if seen[host] {
				return paramDuplicateHost
			}
			seen[host] = true
		case "forbidden":
			// Literal values, not patterns.
		case "exempt_vlans":
			n, err := strconv.Atoi(s)
			if err != nil || n < 1 || n > 4094 || strconv.Itoa(n) != s {
				return paramVLAN
			}
		default:
			if _, err := path.Match(s, ""); err != nil {
				return paramGlob
			}
		}
		return ""
	}
	switch items := value.(type) {
	case []string:
		for _, s := range items {
			if msg := validate(s); msg != "" {
				return msg
			}
		}
	case []any:
		for _, item := range items {
			s, ok := item.(string)
			if !ok {
				return paramEmptyItem
			}
			if msg := validate(s); msg != "" {
				return msg
			}
		}
	}
	return ""
}
