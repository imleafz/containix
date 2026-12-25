package opsbaseline

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestOpsEndpointsBaseline(t *testing.T) {
	if AuthPublic != "public" || AuthOpsToken != "ops_token" {
		t.Errorf("RouteMeta auth literals drifted: public=%q ops=%q", AuthPublic, AuthOpsToken)
	}
	if len(OpsEndpoints) == 0 {
		t.Fatal("OpsEndpoints must not be empty")
	}
	seenPath := make(map[string]bool, len(OpsEndpoints))
	seenID := make(map[string]bool, len(OpsEndpoints))
	seenOp := make(map[string]bool, len(OpsEndpoints))
	byPath := make(map[string]Endpoint, len(OpsEndpoints))
	prefixRoutes := make([]Endpoint, 0, 1)
	idPattern := regexp.MustCompile(`^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*)+$`)
	opPattern := regexp.MustCompile(`^[a-z][a-zA-Z0-9]*$`)
	anonymous := map[string]bool{PathHealth: true, PathReady: true}
	namedProfilePattern := regexp.MustCompile(`^/debug/pprof/\{[a-z][a-z0-9_]*\}$`)
	namedProfileNamePattern := regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

	for _, ep := range OpsEndpoints {
		if !strings.HasPrefix(ep.Path, "/") {
			t.Errorf("endpoint path %q must be absolute", ep.Path)
		}
		key := ep.Method + " " + ep.Path
		if seenPath[key] {
			t.Errorf("duplicate endpoint %q", key)
		}
		seenPath[key] = true
		byPath[ep.Path] = ep
		if ep.Method != http.MethodGet {
			t.Errorf("%s: baseline ops endpoints must be GET, got %q", ep.Path, ep.Method)
		}
		if ep.Surface != SurfaceProbe {
			t.Errorf("%s: surface must be %q, got %q", ep.Path, SurfaceProbe, ep.Surface)
		}
		if !ep.RateLimitExempt {
			t.Errorf("%s: probes/metrics/pprof must be rate-limit exempt", ep.Path)
		}
		if !idPattern.MatchString(ep.ID) {
			t.Errorf("%s: invalid route id %q", ep.Path, ep.ID)
		}
		if seenID[ep.ID] {
			t.Errorf("duplicate route id %q", ep.ID)
		}
		seenID[ep.ID] = true
		if !opPattern.MatchString(ep.OperationID) {
			t.Errorf("%s: invalid operation id %q", ep.Path, ep.OperationID)
		}
		if seenOp[ep.OperationID] {
			t.Errorf("duplicate operation id %q", ep.OperationID)
		}
		seenOp[ep.OperationID] = true
		if ep.PathPrefix {
			prefixRoutes = append(prefixRoutes, ep)
			if ep.Path != PathPprofPrefix {
				t.Errorf("%s: only %s may be declared as a prefix path", ep.Path, PathPprofPrefix)
			}
		} else if strings.HasSuffix(ep.Path, "/") {
			t.Errorf("%s: path must not end with / unless explicitly exempted", ep.Path)
		}
		if strings.Contains(ep.Path, "{") {
			t.Errorf("%s: baseline ops endpoints must use literal paths; named pprof profiles are validated by the handler under the single prefix RouteMeta", ep.Path)
		}

		if anonymous[ep.Path] {
			if ep.Auth != AuthPublic || ep.DisabledByDefault || ep.RequiresConfiguredToken || ep.TokenEnv != "" {
				t.Errorf("%s: must be anonymous, enabled by default and not token-backed", ep.Path)
			}
			continue
		}
		if ep.Auth != AuthOpsToken {
			t.Errorf("%s: must require ops_token, got auth=%q", ep.Path, ep.Auth)
		}
		if !ep.RequiresConfiguredToken || ep.TokenEnv == "" {
			t.Errorf("%s: ops_token endpoint must declare RequiresConfiguredToken and TokenEnv", ep.Path)
		}
		switch ep.Path {
		case PathMetrics:
			if ep.TokenEnv != EnvMetricsToken {
				t.Errorf("%s: TokenEnv = %q, want %q", ep.Path, ep.TokenEnv, EnvMetricsToken)
			}
		case PathPprofIndex:
			if !ep.DisabledByDefault {
				t.Errorf("%s: pprof must be disabled by default", ep.Path)
			}
			if ep.TokenEnv != EnvPprofToken {
				t.Errorf("%s: TokenEnv = %q, want %q", ep.Path, ep.TokenEnv, EnvPprofToken)
			}
		default:
			t.Errorf("%s: unexpected non-anonymous ops endpoint", ep.Path)
		}
	}
	for _, path := range []string{PathHealth, PathReady, PathMetrics, PathPprofIndex} {
		if _, ok := byPath[path]; !ok {
			t.Errorf("required endpoint %q missing from baseline", path)
		}
	}

	if PathPprofPrefix != PathPprofIndex {
		t.Errorf("PathPprofPrefix = %q, PathPprofIndex = %q; both must name the single /debug/pprof/ prefix RouteMeta", PathPprofPrefix, PathPprofIndex)
	}
	if len(prefixRoutes) != 1 {
		t.Fatalf("expected exactly one fixed prefix RouteMeta, got %d", len(prefixRoutes))
	}
	pprof := prefixRoutes[0]
	if pprof.Path != PathPprofPrefix {
		t.Errorf("pprof prefix path = %q, want %q", pprof.Path, PathPprofPrefix)
	}
	if pprof.ID != "probe.pprof.index.get" || pprof.OperationID != "getPprofIndex" {
		t.Errorf("pprof RouteMeta = %q/%q, want probe.pprof.index.get/getPprofIndex", pprof.ID, pprof.OperationID)
	}
	if pprof.Auth != AuthOpsToken || !pprof.DisabledByDefault || !pprof.RequiresConfiguredToken || pprof.TokenEnv != EnvPprofToken {
		t.Errorf("pprof RouteMeta flags drifted: %+v", pprof)
	}
	pprofEndpointCount := 0
	for _, ep := range OpsEndpoints {
		if strings.HasPrefix(ep.Path, PathPprofPrefix) {
			pprofEndpointCount++
		}
	}
	if pprofEndpointCount != 1 {
		t.Errorf("expected exactly one pprof prefix RouteMeta covering the pprof subtree, got %d", pprofEndpointCount)
	}
	if ep, ok := byPath[PathMetrics]; ok {
		if !ep.RequiresConfiguredToken || ep.TokenEnv != EnvMetricsToken {
			t.Errorf("%s: must require configured token from %s", PathMetrics, EnvMetricsToken)
		}
	}

	if !namedProfilePattern.MatchString(PathPprofNamed) {
		t.Errorf("PathPprofNamed %q must be a single-segment parameter route", PathPprofNamed)
	}
	if !strings.HasPrefix(PathPprofNamed, PathPprofPrefix) {
		t.Errorf("PathPprofNamed %q must be under the unique prefix route %q", PathPprofNamed, PathPprofPrefix)
	}
	fixedPprofSubpaths := map[string]string{
		"cmdline": PathPprofCmdline,
		"profile": PathPprofProfile,
		"symbol":  PathPprofSymbol,
		"trace":   PathPprofTrace,
	}
	for name, path := range fixedPprofSubpaths {
		if path != PathPprofPrefix+name {
			t.Errorf("fixed pprof subpath %q = %q, want %q", name, path, PathPprofPrefix+name)
		}
	}
	wantNamedProfiles := []string{"heap", "goroutine", "allocs", "block", "mutex", "threadcreate"}
	if strings.Join(PprofNamedProfiles, ",") != strings.Join(wantNamedProfiles, ",") {
		t.Errorf("PprofNamedProfiles = %v, want %v", PprofNamedProfiles, wantNamedProfiles)
	}
	seenNamedProfile := make(map[string]bool, len(PprofNamedProfiles))
	for _, profile := range PprofNamedProfiles {
		if !namedProfileNamePattern.MatchString(profile) {
			t.Errorf("named profile %q must be a single path segment", profile)
		}
		if seenNamedProfile[profile] {
			t.Errorf("duplicate named profile %q", profile)
		}
		seenNamedProfile[profile] = true
		if _, reserved := fixedPprofSubpaths[profile]; reserved {
			t.Errorf("named profile %q collides with a fixed pprof subpath", profile)
		}
		if _, exists := byPath[PathPprofPrefix+profile]; exists {
			t.Errorf("named profile %q must be handled under the single prefix RouteMeta, not registered separately", profile)
		}
	}
	if len(seenPath) != len(OpsEndpoints) || len(seenID) != len(OpsEndpoints) || len(seenOp) != len(OpsEndpoints) {
		t.Errorf("endpoint/id/operation uniqueness mismatch")
	}
}

func TestObservabilityDefaults(t *testing.T) {
	if !DefaultMetricsEnabled {
		t.Error("metrics collection must default to enabled (exposure still requires token)")
	}
	if DefaultPprofEnabled {
		t.Error("pprof must default to disabled")
	}
	if DefaultTLSEnabled {
		t.Error("built-in TLS must default to disabled (TLS terminates at trusted proxy by default)")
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
	if DefaultReadyProbeTimeout != 2*time.Second || DefaultReadyCacheTTL != 5*time.Second {
		t.Errorf("ready probe defaults drifted: timeout=%v cache=%v", DefaultReadyProbeTimeout, DefaultReadyCacheTTL)
	}
	if DefaultMaxBodyBytes != 1<<20 {
		t.Errorf("default max body bytes = %d, want 1 MiB", DefaultMaxBodyBytes)
	}
	if DefaultReadHeaderTimeout != 5*time.Second || DefaultReadTimeout != 60*time.Second ||
		DefaultIdleTimeout != 120*time.Second || DefaultMaxHeaderBytes != 64<<10 ||
		DefaultAccessLogSlowThreshold != 2*time.Second {
		t.Errorf("HTTP server defaults drifted: header=%v read=%v idle=%v maxHeaders=%d slow=%v",
			DefaultReadHeaderTimeout, DefaultReadTimeout, DefaultIdleTimeout, DefaultMaxHeaderBytes, DefaultAccessLogSlowThreshold)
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

	wantFileEnvs := map[string]bool{
		EnvDatabaseURLFile:   true,
		EnvInternalTokenFile: true,
		EnvMetricsTokenFile:  true,
		EnvPprofTokenFile:    true,
	}
	if len(ServerSecretFileEnvs) != len(wantFileEnvs) {
		t.Errorf("ServerSecretFileEnvs = %v, want exactly the four server secret _FILE variants", ServerSecretFileEnvs)
	}
	for _, name := range ServerSecretFileEnvs {
		if !wantFileEnvs[name] {
			t.Errorf("unexpected server secret _FILE variant %q", name)
		}
		if !seen[name] {
			t.Errorf("server secret _FILE variant %q missing from ServerConfigEnvs", name)
		}
		if strings.Contains(name, "CONTAINIX_AGENT_") {
			t.Errorf("Agent secrets must not derive _FILE variants: %q", name)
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
	if DefaultStorageSubdir != "storage" {
		t.Errorf("default storage subdir = %q, want storage", DefaultStorageSubdir)
	}
	if DefaultTrivyCacheSubdir != "trivy-cache" {
		t.Errorf("default Trivy cache subdir = %q, want trivy-cache", DefaultTrivyCacheSubdir)
	}
	if DefaultEventRetention != 24*time.Hour {
		t.Errorf("default event retention = %v, want 24h", DefaultEventRetention)
	}
	if DefaultTrustedProxyMaxItems != 64 {
		t.Errorf("trusted proxy max items = %d, want 64", DefaultTrustedProxyMaxItems)
	}
}
