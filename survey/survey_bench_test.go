package survey_test

import (
	"fmt"
	"strconv"
	"testing"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/survey"
)

func BenchmarkSurveyFleet(b *testing.B) {
	fleet := make([]survey.Sample, 1000)
	hosts := []string{"192.0.2.10", "192.0.2.11"}
	for i := range fleet {
		region := fmt.Sprintf("reg%d", i/200)
		site := fmt.Sprintf("site%d", i/20)
		fleet[i] = sample("sw"+strconv.Itoa(i), region, site, hosts, region)
		p := fleet[i].Posture
		p.Time.Source = "loopback0"
		p.Logging.Hosts = []baseline.Server{{Host: "192.0.2.20", VRF: "logging"}}
	}
	for _, mode := range []struct {
		name string
		opts survey.Options
	}{
		{name: "hosts"}, {name: "endpoints", opts: survey.Options{ExactEndpoints: true}},
	} {
		b.Run(mode.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				s, err := mode.opts.Build(fleet, 0.6)
				if err != nil || s.Devices != len(fleet) {
					b.Fatalf("measure: %v", err)
				}
			}
		})
	}
}
