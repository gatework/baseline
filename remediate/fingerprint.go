package remediate

import (
	"context"
	"fmt"
	"strings"

	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"
)

// StateFingerprint identifies the normalized device configuration across native and
// terminal-captured backups. Only a known read command at the head and a prompt
// matching the inventory hostname at the tail are removed. Evidence still cites
// lines and SHA-256 of the unmodified input.
func StateFingerprint(ctx context.Context, d device.Device, doc *config.Document) (evidence.Digest, error) {
	if doc == nil {
		return "", fmt.Errorf("%w: missing configuration", ErrInvalid)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	content := doc.Content()
	start, end := 1, content.Len()
	for start <= end {
		l, _ := content.Line(start)
		if strings.TrimSpace(l.Text) != "" {
			break
		}
		start++
	}
	for start <= end {
		l, _ := content.Line(end)
		if strings.TrimSpace(l.Text) != "" {
			break
		}
		end--
	}
	head, _ := content.Line(start)
	tail, _ := content.Line(end)
	echo, prompt := captureFrame(doc.Dialect().Name, d.Name, head.Text, tail.Text)
	if !echo && !prompt {
		if start > end {
			return "", fmt.Errorf("%w: empty configuration", ErrInvalid)
		}
		return doc.Digest(), nil
	}
	if echo {
		start++
	}
	if prompt {
		end--
	}
	body, ok := content.Span(start, end)
	if !ok {
		return "", fmt.Errorf("%w: empty captured configuration", ErrInvalid)
	}
	native, err := config.Parse(ctx, body, doc.Dialect(), parse.Limits{})
	if err != nil {
		return "", err
	}
	return native.Digest(), nil
}

func captureFrame(dialect, name, head, tail string) (echo, prompt bool) {
	switch dialect {
	case "comware":
		echo = head == "dis cur" || head == "display current-configuration"
		prompt = name != "" && strings.EqualFold(tail, "<"+name+">")
	case "ios", "nxos":
		echo = head == "show running-config" || head == "show run"
		prompt = name != "" && strings.EqualFold(tail, name+"#")
	case "hillstone":
		echo = head == "show configuration running"
		prompt = name != "" && strings.EqualFold(tail, name+"#")
	}
	return echo, prompt
}
