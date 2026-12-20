package router

import (
	"fmt"
	"html"
	"io"
	"net/http"
)

// SystemLog fetches the router's general system log from /Main_LogStatus_Content.asp.
// On Asuswrt-Merlin / custom firmware with dnsmasq log-queries enabled, this log
// contains per-client DNS queries and answers. Stock ASUSWRT generally does not
// log DNS queries here.
func (c *Client) SystemLog() (string, error) {
	req, err := http.NewRequest("GET", c.baseURL+"/Main_LogStatus_Content.asp", nil)
	if err != nil {
		return "", fmt.Errorf("build system log request: %w", err)
	}
	req.Header.Set("Referer", c.baseURL+"/index.asp")

	resp, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch system log: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("read system log body: %w", err)
	}

	return ParseSystemLog(body)
}

// ParseSystemLog extracts the plain-text syslog body from /Main_LogStatus_Content.asp.
func ParseSystemLog(body []byte) (string, error) {
	if isLoginRedirect(body) {
		return "", ErrNotAuthenticated
	}
	m := reTextarea.FindSubmatch(body)
	if m == nil {
		return "", fmt.Errorf("system log textarea not found in Main_LogStatus_Content.asp response")
	}
	return html.UnescapeString(string(m[1])), nil
}
