package httpnodes

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

const (
	defaultConnectSeconds = 8
	netCheckBytes         = 1 << 20
)

// Each resource represents one location. Empty URLs omit that test at this location.
type checkResource struct {
	Name     string `json:"name"`
	Ping     string `json:"ping,omitempty"`
	Download string `json:"download,omitempty"`
	Upload   string `json:"upload,omitempty"`
}

type checkConfig struct {
	Resources []checkResource `json:"resources"`
	Locations int             `json:"locations"`
}

func libreSpeedResource(name, base string) checkResource {
	return checkResource{Name: name, Ping: base + "/empty.php", Download: base + "/garbage.php?ckSize=1", Upload: base + "/empty.php"}
}

// OVHcloud serves an empty response to GET and accepts POST at its upload URL.
func ovhSpeedResource(name, host string) checkResource {
	base := "https://" + host + ".speedtest.network.ovh.net"
	return checkResource{Name: name, Ping: base + "/speedtest/upload", Download: base + "/files/1Mb.dat", Upload: base + "/speedtest/upload"}
}

func parseCheckConfig(raw string) (checkConfig, error) {
	// Regional measurement servers and one anycast edge.
	cfg := checkConfig{Locations: 2}
	defaults := []checkResource{
		libreSpeedResource("Frankfurt", "https://fra.speedtest.clouvider.net/backend"),
		libreSpeedResource("Chicago", "https://chispeed.sharktech.net/backend"),
		libreSpeedResource("Prague", "https://speedtest.cesnet.cz/backend"),
		libreSpeedResource("Los Angeles", "https://la.speedtest.clouvider.net/backend"),
		ovhSpeedResource("Mumbai", "bom1-ynm1"),
		ovhSpeedResource("Singapore", "sin1-sgp"),
		ovhSpeedResource("Sydney", "syd1-sy2"),
		{Name: "Cloudflare edge", Ping: "https://speed.cloudflare.com/__down?bytes=0", Download: "https://speed.cloudflare.com/__down?bytes=1048576", Upload: "https://speed.cloudflare.com/__up"},
	}
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "{") || !json.Valid([]byte(raw)) {
		return cfg, errors.New("configuration must be a JSON object")
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return cfg, err
	}
	if cfg.Resources == nil {
		cfg.Resources = defaults
	}
	if cfg.Locations < 1 || cfg.Locations > 32 || len(cfg.Resources) == 0 || len(cfg.Resources) > 32 {
		return cfg, errors.New("specify 1 to 32 locations and 1 to 32 resources")
	}
	for i, r := range cfg.Resources {
		if strings.TrimSpace(r.Name) == "" || (r.Ping == "" && r.Download == "" && r.Upload == "") {
			return cfg, fmt.Errorf("resource %d needs a name and at least one test URL", i+1)
		}
		for _, target := range []string{r.Ping, r.Download, r.Upload} {
			if target == "" {
				continue
			}
			u, err := url.ParseRequestURI(target)
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil {
				return cfg, fmt.Errorf("resource %d needs an HTTP or HTTPS URL without credentials", i+1)
			}
		}
	}
	return cfg, nil
}
