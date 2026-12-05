package core

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const discoveryTimeout = 4 * time.Second

// Use a connected UDP socket per peer: the kernel filters replies by endpoint.
// One deadline bounds the entire lookup, including DNS and intermediate replies.
func dialDiscovery(ctx context.Context, address string) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp4", address)
	if err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func discoveryGet(conn net.Conn, p *appProfile, path string, warmup bool) (*DHResponse, error) {
	seq := nextCSeqFor(p)
	req := buildDHRequest(p.verbGet, path, "", !warmup || p.warmupAuth, seq, p, "", warmup)
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	var buf [8192]byte
	for {
		n, err := conn.Read(buf[:])
		if err != nil {
			return nil, err
		}
		res := ParseDHResponse(string(buf[:n]))
		if echoed := res.Headers["CSeq"]; echoed != "" {
			id, err := strconv.ParseInt(echoed, 10, 64)
			if err != nil || uint32(id) != seq {
				continue
			}
		}
		if res.Code >= 100 && res.Code < 200 {
			continue
		}
		if !warmup && res.Code == 404 {
			return nil, errDeviceNotFound
		}
		if res.Code != 200 {
			return nil, fmt.Errorf("%s: %d %s", path, res.Code, res.Status)
		}
		return res, nil
	}
}

func probeCloud(ctx context.Context, serial string, p *appProfile) error {
	address := net.JoinHostPort(p.mainServer, strconv.Itoa(p.mainPort))
	main, err := dialDiscovery(ctx, address)
	if err != nil {
		return err
	}
	// The warmup is advisory. Reserve most of the shared budget for the
	// SN lookup and device probe. A late unnumbered warmup reply must
	// never be mistaken for the lookup response on the next socket.
	deadline, _ := ctx.Deadline()
	if err := main.SetReadDeadline(time.Now().Add(time.Until(deadline) / 4)); err != nil {
		main.Close()
		return err
	}
	if _, err := discoveryGet(main, p, p.warmupPath, true); err != nil {
		main.Close()
		main, err = dialDiscovery(ctx, address)
		if err != nil {
			return err
		}
	}
	defer main.Close()
	if err := main.SetReadDeadline(deadline); err != nil {
		return err
	}
	res, err := discoveryGet(main, p, "/online/p2psrv/"+serial, false)
	if err != nil {
		return err
	}
	us := res.Body["body/US"]
	host, port, err := net.SplitHostPort(us)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || host == "" || portErr != nil || number == 0 {
		return fmt.Errorf("invalid US address %q", us)
	}
	device, err := dialDiscovery(ctx, us)
	if err != nil {
		return err
	}
	defer device.Close()
	_, err = discoveryGet(device, p, "/probe/device/"+serial, false)
	return err
}

// Workers only write their own result. Iterating in registry order after the
// join keeps both the menu and same-cloud fallback independent of arrival order.
func discoverCloud(serial string, clouds []cloudFamily, timeout time.Duration, input io.Reader, output io.Writer) ([]*appProfile, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var wg sync.WaitGroup
	outcomes := make([][]error, len(clouds))
	for i, cloud := range clouds {
		outcomes[i] = make([]error, len(cloud.profiles))
		for j, p := range cloud.profiles {
			wg.Go(func() { outcomes[i][j] = probeCloud(ctx, serial, p) })
		}
	}
	wg.Wait()
	var matches []cloudFamily
	var failures []string
	for i, cloud := range clouds {
		var found []*appProfile
		for j, p := range cloud.profiles {
			err := outcomes[i][j]
			switch {
			case err == nil:
				found = append(found, p)
			case errors.Is(err, errDeviceNotFound):
				continue
			default:
				if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
					err = fmt.Errorf("timeout")
				}
				failures = append(failures, fmt.Sprintf("%s/%s: %v", cloud.label, p.name, err))
			}
		}
		if len(found) > 0 {
			cloud.profiles = found
			matches = append(matches, cloud)
		}
	}
	switch len(matches) {
	case 0:
		if len(failures) > 0 {
			return nil, fmt.Errorf("SN lookup incomplete: %s", strings.Join(failures, "; "))
		}
		return nil, fmt.Errorf("SN not found on selected clouds")
	case 1:
		return matches[0].profiles, nil
	}
	var labels, ids []string
	for _, c := range matches {
		labels = append(labels, c.label)
		ids = append(ids, c.id)
	}
	fmt.Fprintf(output, "SN found on multiple clouds: %s\n", strings.Join(labels, ", "))
	if input != nil {
		scanner := bufio.NewScanner(input)
		for {
			fmt.Fprintf(output, "Choose the cloud to connect to [%s]: ", strings.Join(ids, "/"))
			if !scanner.Scan() {
				break
			}
			choice := strings.TrimSpace(scanner.Text())
			for _, c := range matches {
				if strings.EqualFold(choice, c.id) || strings.EqualFold(choice, c.label) {
					return c.profiles, nil
				}
			}
		}
		if err := scanner.Err(); err != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("specify --cloud %s", strings.Join(ids, " or --cloud "))
}
