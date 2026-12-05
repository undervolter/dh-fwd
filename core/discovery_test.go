package core

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func localProfile(peer *dhTestPeer, base *appProfile) *appProfile {
	p := *base
	p.mainServer, p.mainPort = "127.0.0.1", peer.port
	return &p
}

func TestDiscoveryOverlappingClouds(t *testing.T) {
	dahua, amcrest := newDHTestPeer(t), newDHTestPeer(t)
	started := make(chan struct{})
	// Dahua cannot finish its lookup until Amcrest has started as well.
	dahua.setRespFn(func(raw string) (string, bool) {
		if strings.Contains(raw, "/online/p2psrv/") {
			select {
			case <-started:
			case <-time.After(time.Second):
				return "", true
			}
		}
		return "", false
	})
	amcrest.setRespFn(func(raw string) (string, bool) {
		if strings.Contains(raw, "/online/p2psrv/") {
			select {
			case <-started:
			default:
				close(started)
			}
			time.Sleep(30 * time.Millisecond)
		}
		return "", false
	})
	a, b := localProfile(dahua, smartpssProfile), localProfile(amcrest, amcrestProfile)
	clouds := []cloudFamily{{"dahua", "Dahua", []*appProfile{a}}, {"amcrest", "Amcrest", []*appProfile{b}}}
	var out bytes.Buffer
	selected, err := discoverCloud("TEST", clouds, 2*time.Second, strings.NewReader("bogus\nAmCrEsT\n"), &out)
	if err != nil || len(selected) != 1 || selected[0] != b || !strings.Contains(out.String(), "SN found on multiple clouds: Dahua, Amcrest") {
		t.Fatalf("selection = %v, err = %v, output = %q", selected, err, out.String())
	}
	ok, _ := verifyDevice("TEST", selected[0], 0, "", "", "", nil, false)
	if !ok {
		t.Fatal("selected profile did not establish a channel")
	}
	for peer, want := range map[*dhTestPeer]bool{dahua: false, amcrest: true} {
		if got := strings.Contains(strings.Join(peer.requests(), "\n"), "/p2p-channel"); got != want {
			t.Errorf("channel sent = %v, want %v", got, want)
		}
	}
}

func TestDiscoveryGroupsProfilesAndHonorsDeadline(t *testing.T) {
	p, silent := newDHTestPeer(t), newDHTestPeer(t)
	silent.setRespFn(func(string) (string, bool) { return "", true })
	a, b := localProfile(p, smartpssProfile), localProfile(p, dmssProfile)
	clouds := []cloudFamily{{"dahua", "Dahua", []*appProfile{a, b}}, {"cpp", "CP Plus", []*appProfile{localProfile(silent, dmssProfile)}}}
	got, err := discoverCloud("TEST", clouds, 300*time.Millisecond, nil, io.Discard)
	if err != nil || len(got) != 2 || got[0] != a || got[1] != b {
		t.Fatalf("ordered profiles = %v, err = %v", got, err)
	}
}

func TestDiscoveryRejectsUnconfirmedRoutes(t *testing.T) {
	for _, tc := range []struct{ name, path, reply, want string }{
		{"miss", "/online/p2psrv/", "HTTP/1.1 404 Not Found\r\n\r\n", "not found"},
		{"missing address", "/online/p2psrv/", "HTTP/1.1 200 OK\r\n\r\n", "US"},
		{"bad port", "/online/p2psrv/", "HTTP/1.1 200 OK\r\n\r\n<body><US>127.0.0.1:0</US></body>", "US"},
		{"absent device", "/probe/device/", "HTTP/1.1 404 Not Found\r\n\r\n", "not found"},
		{"auth error", "/probe/device/", "HTTP/1.1 401 Unauthorized\r\n\r\n", "401"},
		{"silent", "/probe/device/", "", "timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newDHTestPeer(t)
			p.setRespFn(func(raw string) (string, bool) { return tc.reply, strings.Contains(raw, tc.path) })
			_, err := discoverCloud("TEST", []cloudFamily{{"dahua", "Dahua", []*appProfile{localProfile(p, smartpssProfile)}}}, 300*time.Millisecond, nil, io.Discard)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q in %v", tc.want, err)
			}
		})
	}
}

func TestDiscoveryAmbiguousWithoutTerminal(t *testing.T) {
	p := localProfile(newDHTestPeer(t), smartpssProfile)
	_, err := discoverCloud("TEST", []cloudFamily{{"dahua", "Dahua", []*appProfile{p}}, {"amcrest", "Amcrest", []*appProfile{p}}}, time.Second, nil, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "--cloud") {
		t.Fatalf("ambiguous selection = %v", err)
	}
}

func TestDiscoveryAcceptsDisplayedCloudName(t *testing.T) {
	server := newDHTestPeer(t)
	dahua, cpp := localProfile(server, smartpssProfile), localProfile(server, dmssProfile)
	clouds := []cloudFamily{{"dahua", "Dahua", []*appProfile{dahua}}, {"cpp", "CP Plus", []*appProfile{cpp}}}
	got, err := discoverCloud("TEST", clouds, time.Second, strings.NewReader("CP Plus\n"), io.Discard)
	if err != nil || len(got) != 1 || got[0] != cpp {
		t.Fatalf("select CP Plus: %v, %v", got, err)
	}
}

func TestCloudScope(t *testing.T) {
	for _, tc := range []struct{ cloud, app, want string }{
		{"", "", "[dahua amcrest cpp]"}, {"DaHuA", "", "[dahua]"}, {"", "dmss", "[dahua]"}, {"cpp", "gcmob-ctc", "[cpp]"}, {"amcrest", "amcrest", "[amcrest]"}, {"cpp", "dmss", ""}, {"other", "", ""}, {"", "unknown", ""},
	} {
		clouds, err := cloudScope(tc.cloud, tc.app)
		if tc.want == "" {
			if err == nil {
				t.Errorf("expected error for %q/%q", tc.cloud, tc.app)
			}
			continue
		}
		var names []string
		for _, c := range clouds {
			names = append(names, c.id)
		}
		if err != nil || fmt.Sprint(names) != tc.want {
			t.Fatalf("%q/%q: got %v, %v", tc.cloud, tc.app, names, err)
		}
		if tc.app != "" && (len(clouds[0].profiles) != 1 || clouds[0].profiles[0].name != tc.app) {
			t.Fatalf("app pin ignored for %s", tc.app)
		}
	}
}

func TestDiscoveryOptionalWarmup(t *testing.T) {
	for _, response := range []string{"", "HTTP/1.1 404 Not Found\r\n\r\n"} {
		p := newDHTestPeer(t)
		p.setRespFn(func(raw string) (string, bool) {
			return response, strings.Contains(raw, "/probe/p2psrv ")
		})
		profile := localProfile(p, smartpssProfile)
		_, err := discoverCloud("TEST", []cloudFamily{{"dahua", "Dahua", []*appProfile{profile}}}, time.Second, nil, io.Discard)
		if err != nil {
			t.Fatalf("optional warmup %q blocked a valid route: %v", response, err)
		}
	}
}

// Exercise the real flag parser and both diagnostic entry points without a camera.
func TestDiscoveryCLI(t *testing.T) {
	if port := os.Getenv("DH_FWD_TEST_CLOUD_PORT"); port != "" {
		number, err := strconv.Atoi(port)
		if err != nil {
			t.Fatal(err)
		}
		local := *amcrestProfile
		local.mainServer, local.mainPort = "127.0.0.1", number
		cloudFamilies = []cloudFamily{{"amcrest", "Amcrest", []*appProfile{&local}}}
		os.Args = append([]string{"dh-fwd"}, os.Args[len(os.Args)-4:]...)
		Execute()
		return
	}
	for _, tc := range []struct{ mode, flag string }{{"--info", "-cl"}, {"--test", "--cloud"}} {
		p := newDHTestPeer(t)
		cmd := exec.Command(os.Args[0], "-test.run=^TestDiscoveryCLI$", "--", "TEST", tc.mode, tc.flag, "amcrest")
		cmd.Env = append(os.Environ(), fmt.Sprintf("DH_FWD_TEST_CLOUD_PORT=%d", p.port))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", tc.mode, err, out)
		}
		requests := strings.Join(p.requests(), "\n")
		if !strings.Contains(requests, "/info/device/TEST") || strings.Contains(requests, "/p2p-channel") {
			t.Fatalf("unexpected %s traffic", tc.mode)
		}
	}
	for _, flag := range []string{"--app", "--cloud", "-cl"} {
		p := newDHTestPeer(t)
		cmd := exec.Command(os.Args[0], "-test.run=^TestDiscoveryCLI$", "--", "TEST", "--info", flag, "")
		cmd.Env = append(os.Environ(), fmt.Sprintf("DH_FWD_TEST_CLOUD_PORT=%d", p.port))
		if err := cmd.Run(); err == nil || len(p.requests()) != 0 {
			t.Fatalf("empty %s should fail before discovery", flag)
		}
	}
}
