# Shared gates come from the published go-standards; see standard.mk.
include standard.mk

CHECK_EXTRA := modverify

.PHONY: modverify build corpus fuzz
modverify:
	$(GO) mod verify

build:
	$(GO) build -o bin/baseline ./cmd/baseline

# Private corpus: real configuration backups kept outside the repository.
corpus:
	BASELINE_CORPUS="$(BASELINE_CORPUS)" $(GO) test -count=1 -run '^TestPrivateCorpus$$' -v ./internal/workflow

FUZZTIME ?= 30s
FUZZ_VENDORS := $(addprefix fuzz-,comware nxos ios hillstone panos alteon)
.PHONY: $(FUZZ_VENDORS) fuzz-policy fuzz-plan fuzz-report fuzz-probe
fuzz: $(FUZZ_VENDORS) fuzz-policy fuzz-plan fuzz-report fuzz-probe

$(FUZZ_VENDORS): fuzz-%:
	$(GO) test -run '^$$' -fuzz '^FuzzExtract$$' -fuzztime $(FUZZTIME) ./vendors/$*

fuzz-policy:
	$(GO) test -run '^$$' -fuzz '^FuzzPolicy$$' -fuzztime $(FUZZTIME) ./policy

fuzz-plan:
	$(GO) test -run '^$$' -fuzz '^FuzzPlan$$' -fuzztime $(FUZZTIME) ./remediate

fuzz-report:
	$(GO) test -run '^$$' -fuzz '^FuzzReport$$' -fuzztime $(FUZZTIME) ./internal/cli

fuzz-probe:
	$(GO) test -run '^$$' -fuzz '^FuzzProbeResponse$$' -fuzztime $(FUZZTIME) ./internal/deploy
