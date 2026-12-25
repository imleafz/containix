package opsbaseline

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestOpsEndpointsBaseline(t *testing.T) {
	if len(OpsEndpoints) == 0 {
		t.Fatal("OpsEndpoints must not be empty")
	}
	seen := make(map[string]bool, len(OpsEndpoints))
	anonymous := map[string]bool{PathHealth: true, PathReady: true}
	for _, ep := range OpsEndpoints {
		if !strings.HasPrefix(ep.Path, "/") {
			t.Errorf("endpoint path %q must be absolute", ep.Path)
		}
		key := ep.Method + " " + ep.Path
		if seen[key] {
			t.Errorf("duplicate endpoint %q", key)
		}
		seen[key] = true
		if ep.Method != http.MethodGet {
			t.Errorf("%s: baseline ops endpoints must be GET, got %q", ep.Path, ep.Method)
		}
		if ep.Surface != SurfaceProbe {
			t.Errorf("%s: surface must be %q, got %q", ep.Path, SurfaceProbe, ep.Surface)
		}
		if !ep.RateLimitExempt {
			t.Errorf("%s: probes/metrics/pprof must be rate-limit exempt", ep.Path)
		}
		if anonymous[ep.Path] {
			if ep.Auth != AuthAnonymous || ep.DisabledByDefault {
				t.Errorf("%s: must be anonymous and enabled by default", ep.Path)
			}
			continue
		}
		if ep.Auth != AuthBearerToken {
			t.Errorf("%s: must require a bearer token, got auth=%q", ep.Path, ep.Auth)
		}
	}
	for _, path := range []string{PathPprofIndex, PathPprofCmdline, PathPprofProfile, PathPprofSymbol, PathPprofTrace} {
		if !strings.HasPrefix(path, PathPprofPrefix) {
			t.Errorf("pprof path %q must be under %q", path, PathPprofPrefix)
		}
		found := false
		for _, ep := range OpsEndpoints {
			if ep.Path == path {
				found = true
				if !ep.DisabledByDefault {
					t.Errorf("%s: pprof must be disabled by default", path)
				}
			}
		}
		if !found {
			t.Errorf("pprof endpoint %q missing from baseline", path)
		}
	}
	if len(seen) != len(OpsEndpoints) {
		t.Errorf("endpoint count mismatch: %d", len(OpsEndpoints))
	}
}

func TestObservabilityDefaults(t *testing.T) {
	if !DefaultMetricsEnabled {
		t.Error("metrics collection must default to enabled (exposure still requires token)")
	}
	if DefaultPprofEnabled {
		t.Error("pprof must default to disabled")
	}
	if DefaultTLSMinVersion != "1.2" {
		t.Errorf("default minimum TLS version = %q, want 1.2", DefaultTLSMinVersion)
	}
	if DefaultLogLevel != "info" {
		t.Errorf("default log level = %q, want info", DefaultLogLevel)
	}
	if DefaultAccessLogSampleRate != 1.0 {
		t.Errorf("default access log sample rate = %v, want 1.0", DefaultAccessLogSampleRate)
	}
	if DefaultServerAddr != ":8090" || DefaultWorkerAddr != ":8091" {
		t.Errorf("unexpected default addresses: server=%q worker=%q", DefaultServerAddr, DefaultWorkerAddr)
	}
	if DefaultShutdownTimeout != 30*time.Second {
		t.Errorf("default shutdown timeout = %v, want 30s", DefaultShutdownTimeout)
	}
}

func TestConfigEnvNames(t *testing.T) {
	seen := make(map[string]bool, len(ServerConfigEnvs))
	for _, name := range ServerConfigEnvs {
		if seen[name] {
			t.Errorf("duplicate config env %q", name)
		}
		seen[name] = true
		if !strings.HasPrefix(name, "CONTAINIX_") {
			t.Errorf("server config env %q must use CONTAINIX_ prefix", name)
		}
		if strings.TrimPrefix(name, "CONTAINIX_") == "" {
			t.Errorf("server config env %q has empty suffix", name)
		}
	}
	for _, required := range []string{
		EnvAddr, EnvWorkerAddr, EnvRole, EnvDBDriver, EnvDatabaseURL,
		EnvDataDir, EnvStorageDir, EnvHAEnabled, EnvInternalURL, EnvInternalToken,
		EnvTrustedProxies, EnvPublicOrigin, EnvTLSEnabled, EnvTLSMinVersion,
		EnvMetricsEnabled, EnvMetricsToken, EnvPprofEnabled, EnvPprofToken,
		EnvKeyringFile, EnvScanBackend, EnvHelmBin, EnvTrivyBin, EnvTrivyOffline,
	} {
		if !seen[required] {
			t.Errorf("required config env %q missing from ServerConfigEnvs", required)
		}
	}
}

func TestToolBaseline(t *testing.T) {
	semver := regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	if !semver.MatchString(HelmPinnedVersion) {
		t.Errorf("invalid pinned Helm version %q", HelmPinnedVersion)
	}
	if !semver.MatchString(TrivyPinnedVersion) {
		t.Errorf("invalid pinned Trivy version %q", TrivyPinnedVersion)
	}
	if DefaultScanBackend != "none" {
		t.Errorf("default scan backend = %q, want none", DefaultScanBackend)
	}
	if DefaultHelmBin != "helm" || DefaultTrivyBin != "trivy" {
		t.Errorf("unexpected default tool binaries: helm=%q trivy=%q", DefaultHelmBin, DefaultTrivyBin)
	}
	if DefaultHelmTimeout != 5*time.Minute || DefaultTrivyTimeout != 5*time.Minute {
		t.Errorf("unexpected default tool timeouts: helm=%v trivy=%v", DefaultHelmTimeout, DefaultTrivyTimeout)
	}
}

func TestConfigDefaults(t *testing.T) {
	if DefaultRole != "all" || DefaultDBDriver != "sqlite" {
		t.Errorf("unexpected role/db defaults: role=%q driver=%q", DefaultRole, DefaultDBDriver)
	}
	if DefaultDataDir != ".tmp/data" {
		t.Errorf("default data dir = %q, want .tmp/data", DefaultDataDir)
	}
	if DefaultEventRetention != 24*time.Hour {
		t.Errorf("default event retention = %v, want 24h", DefaultEventRetention)
	}
	if DefaultTrustedProxyMaxItems != 64 {
		t.Errorf("trusted proxy max items = %d, want 64", DefaultTrustedProxyMaxItems)
	}
}
