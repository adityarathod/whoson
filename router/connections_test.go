package router

import (
	"errors"
	"testing"
)

func TestParseConnStatus_StockTextarea(t *testing.T) {
	fixture := `<!DOCTYPE html>
<html><body>
<textarea cols="63" rows="27" wrap="off" readonly="readonly">
Proto   NATed Address                  Destination Address            State
tcp     192.168.50.10:54321            198.51.100.10:443              ESTABLISHED
tcp     192.168.50.10:54322            198.51.100.11:443              TIME_WAIT
udp     192.168.50.11:51234            203.0.113.5:443                ASSURED
udp     192.168.50.11:51235            192.0.2.53:53
tcp     [2001:db8::10]:44001           [2001:db8:ffff::1]:443         ESTABLISHED
tcp     192.168.50.12:41000            ec2-198-51-100-9.compute.example:443 ESTABLISHED
</textarea>
</body></html>`

	conns, err := ParseConnStatus([]byte(fixture))
	if err != nil {
		t.Fatalf("ParseConnStatus error: %v", err)
	}
	if len(conns) != 6 {
		t.Fatalf("expected 6 connections, got %d: %+v", len(conns), conns)
	}

	if conns[0].Proto != "tcp" || conns[0].SrcIP != "192.168.50.10" || conns[0].SrcPort != "54321" ||
		conns[0].DstIP != "198.51.100.10" || conns[0].DstPort != "443" || conns[0].State != "ESTABLISHED" {
		t.Errorf("unexpected conn[0]: %+v", conns[0])
	}
	if conns[3].Proto != "udp" || conns[3].State != "" || conns[3].DstIP != "192.0.2.53" {
		t.Errorf("unexpected UDP conn without state: %+v", conns[3])
	}
	if conns[4].SrcIP != "2001:db8::10" || conns[4].DstIP != "2001:db8:ffff::1" || conns[4].DstPort != "443" {
		t.Errorf("unexpected IPv6 conn: %+v", conns[4])
	}
	if conns[5].DstIP != "" || conns[5].DstHost != "ec2-198-51-100-9.compute.example" {
		t.Errorf("expected hostname in DstHost and empty DstIP, got %+v", conns[5])
	}
}

func TestParseConnStatus_MerlinConnArray(t *testing.T) {
	fixture := `<script>
var connarray = [
  ['tcp', '192.168.50.10', '55001', '198.51.100.20', '443', 'ESTABLISHED'],
  ['udp', '192.168.50.10:55002', '203.0.113.8:443', 'ASSURED'],
];
</script>`

	conns, err := ParseConnStatus([]byte(fixture))
	if err != nil {
		t.Fatalf("ParseConnStatus error: %v", err)
	}
	if len(conns) != 2 {
		t.Fatalf("expected 2 connections, got %d: %+v", len(conns), conns)
	}
	if conns[0].SrcIP != "192.168.50.10" || conns[0].DstIP != "198.51.100.20" || conns[0].DstPort != "443" {
		t.Errorf("unexpected conn[0]: %+v", conns[0])
	}
	if conns[1].Proto != "udp" || conns[1].SrcPort != "55002" || conns[1].DstIP != "203.0.113.8" {
		t.Errorf("unexpected conn[1]: %+v", conns[1])
	}
}

func TestParseConnStatus_LoginRedirect(t *testing.T) {
	body := `<HTML><HEAD><script>window.top.location.href='/Main_Login.asp';</script></HEAD></HTML>`
	_, err := ParseConnStatus([]byte(body))
	if !errors.Is(err, ErrNotAuthenticated) {
		t.Fatalf("expected ErrNotAuthenticated, got %v", err)
	}
}

func TestParseSystemLog(t *testing.T) {
	fixture := `<html><body><textarea>Apr 21 10:00:01 dnsmasq[123]: reply a.example &lt;CNAME&gt;</textarea></body></html>`
	logText, err := ParseSystemLog([]byte(fixture))
	if err != nil {
		t.Fatalf("ParseSystemLog error: %v", err)
	}
	want := "Apr 21 10:00:01 dnsmasq[123]: reply a.example <CNAME>"
	if logText != want {
		t.Fatalf("got %q, want %q", logText, want)
	}

	loginRedirect := `<HTML><HEAD><script>window.top.location.href='/Main_Login.asp';</script></HEAD></HTML>`
	if _, err := ParseSystemLog([]byte(loginRedirect)); !errors.Is(err, ErrNotAuthenticated) {
		t.Fatalf("expected ErrNotAuthenticated for syslog login redirect, got %v", err)
	}
}
