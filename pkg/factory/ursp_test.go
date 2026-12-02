package factory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUrspConfigLoading(t *testing.T) {
	// Keep a complete, valid fixture independent of deployment configuration.
	// Every case goes through ReadConfig's YAML loading and validation.
	const base = `info:
  version: 1.0.9
  description: URSP configuration test fixture
configuration:
  amfName: AMF
  ngapIpList: [127.0.0.18]
  sbi:
    scheme: http
    registerIPv4: 127.0.0.18
    bindingIPv4: 127.0.0.18
    port: 8000
  serviceNameList: [namf-comm]
  servedGuamiList:
    - plmnId: {mcc: "208", mnc: "93"}
      amfId: cafe00
  supportTaiList:
    - plmnId: {mcc: "208", mnc: "93"}
      tac: "000001"
  plmnSupportList:
    - plmnId: {mcc: "208", mnc: "93"}
      snssaiList:
        - sst: 1
          sd: "010203"
  supportDnnList: [internet]
  nrfUri: http://127.0.0.10:8000
  security:
    integrityOrder: [NIA2]
    cipheringOrder: [NEA0, NEA2]
  networkName: {full: free5GC, short: free}
  t3502Value: 720
  t3512Value: 3600
  non3gppDeregTimerValue: 3240
  t3513: &timer
    enable: true
    expireTime: 6s
    maxRetryTimes: 4
  t3522: *timer
  t3550: *timer
  t3555: *timer
  t3560: *timer
  t3565: *timer
  t3570: *timer
logger:
  enable: true
  level: info
  reportCaller: false
`

	tests := []struct {
		name    string
		ursp    string
		want    bool
		wantErr bool
	}{
		{name: "omitted"},
		{name: "empty mapping", ursp: "  ursp: {}\n"},
		{name: "empty value", ursp: "  ursp:\n"},
		{name: "disabled", ursp: "  ursp:\n    enabled: false\n"},
		{name: "enabled", ursp: "  ursp:\n    enabled: true\n", want: true},
		{name: "invalid string", ursp: "  ursp:\n    enabled: invalid\n", wantErr: true},
		{name: "invalid integer", ursp: "  ursp:\n    enabled: 1\n", wantErr: true},
		{name: "invalid sequence", ursp: "  ursp:\n    enabled: [true]\n", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := strings.Replace(base, "configuration:\n", "configuration:\n"+tt.ursp, 1)
			path := filepath.Join(t.TempDir(), "amfcfg.yaml")
			if writeErr := os.WriteFile(path, []byte(data), 0o600); writeErr != nil {
				t.Fatal(writeErr)
			}
			loaded, loadErr := ReadConfig(path)
			if (loadErr != nil) != tt.wantErr {
				t.Fatalf("ReadConfig() error = %v, want error %v", loadErr, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if got := loaded.GetUrspEnabled(); got != tt.want {
				t.Errorf("GetUrspEnabled() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestGetUrspEnabledNilSafe(t *testing.T) {
	tests := []struct {
		name string
		cfg  *Config
	}{
		{name: "nil config"},
		{name: "nil configuration", cfg: &Config{}},
		{name: "nil ursp", cfg: &Config{Configuration: &Configuration{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.cfg.GetUrspEnabled() {
				t.Fatal("GetUrspEnabled() must default to false")
			}
		})
	}
}
