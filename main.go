package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var logRE = regexp.MustCompile(`^(\S+) \S+ \S+ \[([^\]]+)\] "([^"]*)" (\d{3}) (\S+) "([^"]*)" "([^"]*)"(?:\s+(.*))?$`)
var browserVersionREs = []struct {
	family string
	re     *regexp.Regexp
}{
	{"Edge", regexp.MustCompile(`(?i)\bEdg/([0-9]+(?:\.[0-9]+)*)`)},
	{"Firefox", regexp.MustCompile(`(?i)\bFirefox/([0-9]+(?:\.[0-9]+)*)`)},
	{"Opera", regexp.MustCompile(`(?i)\b(?:OPR|Opera)/([0-9]+(?:\.[0-9]+)*)`)},
	{"Chrome", regexp.MustCompile(`(?i)\b(?:Chrome|CriOS)/([0-9]+(?:\.[0-9]+)*)`)},
	{"Safari", regexp.MustCompile(`(?i)\bVersion/([0-9]+(?:\.[0-9]+)*)`)},
}

type entry struct {
	IP        string
	Time      time.Time
	Method    string
	RawTarget string
	Path      string
	Proto     string
	Status    int
	Bytes     string
	Referrer  string
	UA        string
}

type counter map[string]int

type ipStats struct {
	Requests       int
	ThreatScore    int
	SuspiciousHits int
	BotHits        int
	Statuses       counter
	Methods        counter
	Reasons        counter
	TopPaths       counter
	FirstSeen      time.Time
	LastSeen       time.Time
}

type browserVersionDetail struct {
	Family    string
	Version   string
	Requests  int
	IPCounts  counter
	OSCounts  counter
	URLCounts counter
	Statuses  counter
	FirstSeen time.Time
	LastSeen  time.Time
}

type report struct {
	TotalLines                    int
	ParsedLines                   int
	SkippedLines                  int
	FirstSeen                     time.Time
	LastSeen                      time.Time
	TotalRequests                 int
	RealUserRequests              int
	BotOrMonitorHits              int
	StaticAssetHits               int
	SuspiciousHits                int
	StatusCounts                  counter
	MethodCounts                  counter
	BrowserCounts                 counter
	RealBrowserCounts             counter
	BrowserVersionCounts          counter
	RealBrowserVersionCounts      counter
	BrowserMajorVersionCounts     counter
	RealBrowserMajorVersionCounts counter
	OSCounts                      counter
	RealOSCounts                  counter
	BrowserOSCounts               counter
	RealBrowserOSCounts           counter
	RealURLCounts                 counter
	AreaCounts                    counter
	AreaBrowserCounts             map[string]counter
	BrowserVersionDetails         map[string]*browserVersionDetail
	SuspiciousURLCounts           counter
	ThreatIPs                     map[string]*ipStats
}

type row struct {
	Key   string
	Val   int
	Extra string
}

type versionRow struct {
	Family  string
	Version string
	Count   int
	Label   string
}

func main() {
	logPath := flag.String("log", "access.log", "nginx access log path")
	topN := flag.Int("top", 25, "number of ranked rows to print")
	maxLines := flag.Int("max-lines", 0, "stop after this many lines; 0 means read the whole file")
	jsonOut := flag.Bool("json", false, "emit JSON instead of text")
	keepQuery := flag.Bool("keep-query", false, "include query strings in URL rankings")
	outPath := flag.String("out", "", "write report to path; use 'auto' or a directory for a timestamped filename")
	flag.Parse()

	f, err := os.Open(*logPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open log: %v\n", err)
		os.Exit(1)
	}
	defer f.Close()

	rep := newReport()
	if err := analyze(f, rep, *maxLines, *keepQuery); err != nil {
		fmt.Fprintf(os.Stderr, "analyze log: %v\n", err)
		os.Exit(1)
	}

	w, closeOut, resolvedOut, err := outputWriter(*outPath, *jsonOut)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open output: %v\n", err)
		os.Exit(1)
	}
	if closeOut != nil {
		defer closeOut()
	}

	if *jsonOut {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(os.Stderr, "write json: %v\n", err)
			os.Exit(1)
		}
		if resolvedOut != "" {
			fmt.Fprintf(os.Stderr, "wrote report: %s\n", resolvedOut)
		}
		return
	}

	printReport(w, rep, *topN)
	if resolvedOut != "" {
		fmt.Fprintf(os.Stderr, "wrote report: %s\n", resolvedOut)
	}
}

func outputWriter(out string, jsonOut bool) (io.Writer, func() error, string, error) {
	if out == "" {
		return os.Stdout, nil, "", nil
	}

	path := resolveOutputPath(out, jsonOut)
	f, err := os.Create(path)
	if err != nil {
		return nil, nil, "", err
	}
	return f, f.Close, path, nil
}

func resolveOutputPath(out string, jsonOut bool) string {
	ext := ".txt"
	if jsonOut {
		ext = ".json"
	}
	name := "logscan-report-" + time.Now().Format("20060102-150405") + ext
	if out == "auto" {
		return name
	}
	if st, err := os.Stat(out); err == nil && st.IsDir() {
		return filepath.Join(out, name)
	}
	return out
}

func newReport() *report {
	return &report{
		StatusCounts:                  counter{},
		MethodCounts:                  counter{},
		BrowserCounts:                 counter{},
		RealBrowserCounts:             counter{},
		BrowserVersionCounts:          counter{},
		RealBrowserVersionCounts:      counter{},
		BrowserMajorVersionCounts:     counter{},
		RealBrowserMajorVersionCounts: counter{},
		OSCounts:                      counter{},
		RealOSCounts:                  counter{},
		BrowserOSCounts:               counter{},
		RealBrowserOSCounts:           counter{},
		RealURLCounts:                 counter{},
		AreaCounts:                    counter{},
		AreaBrowserCounts:             map[string]counter{},
		BrowserVersionDetails:         map[string]*browserVersionDetail{},
		SuspiciousURLCounts:           counter{},
		ThreatIPs:                     map[string]*ipStats{},
	}
}

func analyze(r io.Reader, rep *report, maxLines int, keepQuery bool) error {
	sc := bufio.NewScanner(r)
	buf := make([]byte, 0, 1024*1024)
	sc.Buffer(buf, 16*1024*1024)

	for sc.Scan() {
		if maxLines > 0 && rep.TotalLines >= maxLines {
			break
		}
		rep.TotalLines++

		e, ok := parseLine(sc.Text(), keepQuery)
		if !ok {
			rep.SkippedLines++
			continue
		}
		rep.ParsedLines++
		updateReportTimes(rep, e.Time)
		rep.TotalRequests++
		rep.StatusCounts[strconv.Itoa(e.Status)]++
		rep.MethodCounts[e.Method]++

		browser := browserFamily(e.UA)
		browserVersion := browserVersionLabel(browser, e.UA)
		browserMajorVersion := browserMajorVersionLabel(browserVersion)
		osName := osFamily(e.UA)
		browserOS := browser + " on " + osName
		rep.BrowserCounts[browser]++
		rep.BrowserVersionCounts[browserVersion]++
		rep.BrowserMajorVersionCounts[browserMajorVersion]++
		rep.OSCounts[osName]++
		rep.BrowserOSCounts[browserOS]++

		bot := isBotUA(e.UA) || e.Method == "HEAD"
		static := isStaticAsset(e.Path)
		reasons, score := suspicious(e)
		if len(reasons) > 0 {
			rep.SuspiciousHits++
			rep.SuspiciousURLCounts[e.Path]++
			addThreat(rep, e, reasons, score, bot)
		}

		if bot {
			rep.BotOrMonitorHits++
		}
		if static {
			rep.StaticAssetHits++
		}
		if !bot && !static && len(reasons) == 0 {
			rep.RealUserRequests++
			rep.RealURLCounts[e.Path]++
			area := majorArea(e.Path)
			rep.AreaCounts[area]++
			rep.RealBrowserCounts[browser]++
			rep.RealBrowserVersionCounts[browserVersion]++
			rep.RealBrowserMajorVersionCounts[browserMajorVersion]++
			rep.RealOSCounts[osName]++
			rep.RealBrowserOSCounts[browserOS]++
			addBrowserVersionDetail(rep, e, browserVersion, osName)
			if rep.AreaBrowserCounts[area] == nil {
				rep.AreaBrowserCounts[area] = counter{}
			}
			rep.AreaBrowserCounts[area][browserOS]++
		}
	}

	return sc.Err()
}

func updateReportTimes(rep *report, t time.Time) {
	if t.IsZero() {
		return
	}
	if rep.FirstSeen.IsZero() || t.Before(rep.FirstSeen) {
		rep.FirstSeen = t
	}
	if rep.LastSeen.IsZero() || t.After(rep.LastSeen) {
		rep.LastSeen = t
	}
}

func parseLine(line string, keepQuery bool) (entry, bool) {
	m := logRE.FindStringSubmatch(line)
	if m == nil {
		return entry{}, false
	}

	reqParts := strings.Split(m[3], " ")
	if len(reqParts) < 3 {
		return entry{}, false
	}

	status, err := strconv.Atoi(m[4])
	if err != nil {
		return entry{}, false
	}

	t, _ := time.Parse("02/Jan/2006:15:04:05 -0700", m[2])
	path := normalizeTarget(reqParts[1], keepQuery)
	return entry{
		IP:        m[1],
		Time:      t,
		Method:    reqParts[0],
		RawTarget: reqParts[1],
		Path:      path,
		Proto:     reqParts[2],
		Status:    status,
		Bytes:     m[5],
		Referrer:  m[6],
		UA:        m[7],
	}, true
}

func normalizeTarget(raw string, keepQuery bool) string {
	if raw == "" || raw == "*" {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if keepQuery && u.RawQuery != "" {
		return path + "?" + u.RawQuery
	}
	return path
}

func browserFamily(ua string) string {
	l := strings.ToLower(ua)
	switch {
	case ua == "-" || ua == "":
		return "No user agent"
	case strings.Contains(l, "uptimerobot"):
		return "UptimeRobot"
	case strings.Contains(l, "claudebot"):
		return "ClaudeBot"
	case strings.Contains(l, "googlebot"):
		return "Googlebot"
	case strings.Contains(l, "bingbot"):
		return "Bingbot"
	case strings.Contains(l, "edg/"):
		return "Edge"
	case strings.Contains(l, "firefox/"):
		return "Firefox"
	case strings.Contains(l, "opr/") || strings.Contains(l, "opera"):
		return "Opera"
	case strings.Contains(l, "chrome/") || strings.Contains(l, "crios/"):
		return "Chrome"
	case strings.Contains(l, "safari/") && (strings.Contains(l, "version/") || strings.Contains(l, "mobile/")):
		return "Safari"
	case strings.Contains(l, "applewebkit.networking"):
		return "Apple WebKit Networking"
	case strings.Contains(l, "curl/"):
		return "curl"
	case strings.Contains(l, "python-requests"):
		return "python-requests"
	case strings.Contains(l, "bot") || strings.Contains(l, "crawler") || strings.Contains(l, "spider"):
		return "Other bot"
	default:
		return "Other"
	}
}

func browserVersionLabel(browser, ua string) string {
	switch browser {
	case "Chrome", "Edge", "Firefox", "Opera", "Safari":
		for _, candidate := range browserVersionREs {
			if candidate.family != browser {
				continue
			}
			m := candidate.re.FindStringSubmatch(ua)
			if len(m) == 2 {
				return browser + " " + m[1]
			}
		}
		return browser + " unknown version"
	case "Apple WebKit Networking":
		if v := tokenVersion(ua, "macOS/"); v != "" {
			return browser + " macOS " + v
		}
		return browser + " unknown version"
	case "curl":
		if v := tokenVersion(ua, "curl/"); v != "" {
			return "curl " + v
		}
		return "curl unknown version"
	case "python-requests":
		if v := tokenVersion(ua, "python-requests/"); v != "" {
			return "python-requests " + v
		}
		return "python-requests unknown version"
	default:
		return browser
	}
}

func browserMajorVersionLabel(label string) string {
	lastSpace := strings.LastIndexByte(label, ' ')
	if lastSpace < 0 || lastSpace == len(label)-1 {
		return label
	}
	version := label[lastSpace+1:]
	dot := strings.IndexByte(version, '.')
	if dot > 0 {
		return label[:lastSpace+1] + version[:dot]
	}
	return label
}

func tokenVersion(ua, token string) string {
	idx := strings.Index(ua, token)
	if idx < 0 {
		return ""
	}
	start := idx + len(token)
	end := start
	for end < len(ua) {
		ch := ua[end]
		if (ch < '0' || ch > '9') && ch != '.' && ch != '_' {
			break
		}
		end++
	}
	return strings.ReplaceAll(ua[start:end], "_", ".")
}

func osFamily(ua string) string {
	l := strings.ToLower(ua)
	switch {
	case ua == "-" || ua == "":
		return "Unknown OS / device"
	case strings.Contains(l, "bot") || strings.Contains(l, "crawler") || strings.Contains(l, "spider"):
		return "Bot / crawler"
	case strings.Contains(l, "iphone"):
		return "iOS mobile"
	case strings.Contains(l, "ipad"):
		return "iPadOS tablet"
	case strings.Contains(l, "android") && strings.Contains(l, "mobile"):
		return "Android mobile"
	case strings.Contains(l, "android"):
		return "Android tablet"
	case strings.Contains(l, "windows nt"):
		return "Windows desktop"
	case strings.Contains(l, "mac os x") || strings.Contains(l, "macos"):
		return "macOS desktop"
	case strings.Contains(l, "cros"):
		return "ChromeOS desktop"
	case strings.Contains(l, "linux") || strings.Contains(l, "x11"):
		return "Linux desktop/server"
	default:
		return "Unknown OS / device"
	}
}

func isBotUA(ua string) bool {
	l := strings.ToLower(ua)
	botTokens := []string{
		"bot", "crawler", "spider", "slurp", "uptimerobot", "monitor",
		"curl/", "wget", "python-requests", "go-http-client", "httpclient",
		"zgrab", "masscan", "nmap", "nikto", "sqlmap",
	}
	for _, tok := range botTokens {
		if strings.Contains(l, tok) {
			return true
		}
	}
	return ua == "-"
}

func isStaticAsset(path string) bool {
	l := strings.ToLower(path)
	if i := strings.IndexByte(l, '?'); i >= 0 {
		l = l[:i]
	}
	if strings.HasPrefix(l, "/static/") {
		return true
	}
	staticExts := []string{
		".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
		".webp", ".woff", ".woff2", ".ttf", ".eot", ".map",
	}
	for _, ext := range staticExts {
		if strings.HasSuffix(l, ext) {
			return true
		}
	}
	return false
}

func suspicious(e entry) ([]string, int) {
	lpath := strings.ToLower(e.Path)
	lraw := strings.ToLower(e.RawTarget)
	lua := strings.ToLower(e.UA)
	var reasons []string
	score := 0

	add := func(reason string, points int) {
		reasons = append(reasons, reason)
		score += points
	}

	if e.Status == 444 {
		add("nginx closed request with 444", 8)
	} else if e.Status == 401 || e.Status == 403 {
		add(fmt.Sprintf("auth/forbidden status %d", e.Status), 3)
	} else if e.Status == 400 {
		add("bad request status 400", 2)
	}

	patterns := []struct {
		token  string
		reason string
		score  int
	}{
		{"/wp-", "WordPress probe", 9},
		{"/wordpress", "WordPress probe", 9},
		{"/xmlrpc.php", "WordPress XML-RPC probe", 10},
		{"/phpmyadmin", "phpMyAdmin probe", 10},
		{"/.env", "environment file probe", 10},
		{"/.git", "git metadata probe", 10},
		{"../", "path traversal attempt", 10},
		{"%2e%2e", "encoded path traversal attempt", 10},
		{"etc/passwd", "passwd file probe", 10},
		{".php", "PHP probe", 7},
		{"/cgi-bin/", "CGI probe", 8},
		{"select%20", "SQL injection pattern", 9},
		{"union%20", "SQL injection pattern", 9},
		{"<script", "XSS pattern", 9},
		{"%3cscript", "encoded XSS pattern", 9},
	}
	for _, p := range patterns {
		if strings.Contains(lraw, p.token) || strings.Contains(lpath, p.token) {
			add(p.reason, p.score)
		}
	}

	if strings.Contains(lua, "sqlmap") || strings.Contains(lua, "nikto") || strings.Contains(lua, "nmap") {
		add("known security scanner user agent", 10)
	}

	return uniqueReasons(reasons), score
}

func uniqueReasons(reasons []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(reasons))
	for _, r := range reasons {
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out
}

func addThreat(rep *report, e entry, reasons []string, score int, bot bool) {
	st := rep.ThreatIPs[e.IP]
	if st == nil {
		st = &ipStats{
			Statuses:  map[string]int{},
			Methods:   map[string]int{},
			Reasons:   map[string]int{},
			TopPaths:  map[string]int{},
			FirstSeen: e.Time,
			LastSeen:  e.Time,
		}
		rep.ThreatIPs[e.IP] = st
	}
	st.Requests++
	st.ThreatScore += score
	st.SuspiciousHits++
	if bot {
		st.BotHits++
	}
	st.Statuses[strconv.Itoa(e.Status)]++
	st.Methods[e.Method]++
	st.TopPaths[e.Path]++
	for _, r := range reasons {
		st.Reasons[r]++
	}
	if !e.Time.IsZero() {
		if st.FirstSeen.IsZero() || e.Time.Before(st.FirstSeen) {
			st.FirstSeen = e.Time
		}
		if st.LastSeen.IsZero() || e.Time.After(st.LastSeen) {
			st.LastSeen = e.Time
		}
	}
}

func addBrowserVersionDetail(rep *report, e entry, label, osName string) {
	family, version, ok := splitKnownBrowserVersion(label)
	if !ok {
		return
	}

	detail := rep.BrowserVersionDetails[label]
	if detail == nil {
		detail = &browserVersionDetail{
			Family:    family,
			Version:   version,
			IPCounts:  counter{},
			OSCounts:  counter{},
			URLCounts: counter{},
			Statuses:  counter{},
			FirstSeen: e.Time,
			LastSeen:  e.Time,
		}
		rep.BrowserVersionDetails[label] = detail
	}

	detail.Requests++
	detail.IPCounts[e.IP]++
	detail.OSCounts[osName]++
	detail.URLCounts[e.Path]++
	detail.Statuses[strconv.Itoa(e.Status)]++
	if !e.Time.IsZero() {
		if detail.FirstSeen.IsZero() || e.Time.Before(detail.FirstSeen) {
			detail.FirstSeen = e.Time
		}
		if detail.LastSeen.IsZero() || e.Time.After(detail.LastSeen) {
			detail.LastSeen = e.Time
		}
	}
}

func majorArea(path string) string {
	if path == "" || path == "/" {
		return "/"
	}
	trimmed := strings.TrimPrefix(path, "/")
	part := strings.SplitN(trimmed, "/", 2)[0]
	if part == "" {
		return "/"
	}
	return "/" + part + "/"
}

func printReport(w io.Writer, rep *report, topN int) {
	fmt.Fprintf(w, "Nginx Log Analysis\n")
	fmt.Fprintf(w, "==================\n\n")
	fmt.Fprintf(w, "Lines parsed: %d of %d", rep.ParsedLines, rep.TotalLines)
	if rep.SkippedLines > 0 {
		fmt.Fprintf(w, " (%d skipped)", rep.SkippedLines)
	}
	fmt.Fprintf(w, "\n")
	fmt.Fprintf(w, "First log date: %s\n", formatTime(rep.FirstSeen))
	fmt.Fprintf(w, "Last log date:  %s\n", formatTime(rep.LastSeen))
	fmt.Fprintf(w, "Requests: %d total, %d real-user, %d bot/monitor, %d static asset, %d suspicious\n\n",
		rep.TotalRequests, rep.RealUserRequests, rep.BotOrMonitorHits, rep.StaticAssetHits, rep.SuspiciousHits)

	printCounter(w, "Status Codes", rep.StatusCounts, topN)
	printCounter(w, "Methods", rep.MethodCounts, topN)
	printCounter(w, "Browsers - All Traffic", rep.BrowserCounts, topN)
	printCounter(w, "Browsers - Real Users", rep.RealBrowserCounts, topN)
	printCounter(w, "Browser Major Versions - All Traffic", rep.BrowserMajorVersionCounts, topN)
	printCounter(w, "Browser Major Versions - Real Users", rep.RealBrowserMajorVersionCounts, topN)
	printCounter(w, "Browser Exact Versions - All Traffic", rep.BrowserVersionCounts, topN)
	printCounter(w, "Browser Exact Versions - Real Users", rep.RealBrowserVersionCounts, topN)
	printOldestBrowserVersions(w, rep.RealBrowserVersionCounts, topN)
	printBrowserVersionDetails(w, rep.BrowserVersionDetails, topN)
	printCounter(w, "Operating Systems / Devices - All Traffic", rep.OSCounts, topN)
	printCounter(w, "Operating Systems / Devices - Real Users", rep.RealOSCounts, topN)
	printCounter(w, "Browser + OS - All Traffic", rep.BrowserOSCounts, topN)
	printCounter(w, "Browser + OS - Real Users", rep.RealBrowserOSCounts, topN)
	printCounter(w, "Top URLs - Real Users", rep.RealURLCounts, topN)
	printCounter(w, "Major Areas - Real Users", rep.AreaCounts, topN)
	printAreaBrowsers(w, rep.AreaBrowserCounts, topN)
	printCounter(w, "Suspicious URLs", rep.SuspiciousURLCounts, topN)
	printThreats(w, rep.ThreatIPs, topN)
}

func printCounter(w io.Writer, title string, c counter, limit int) {
	fmt.Fprintf(w, "%s\n", title)
	fmt.Fprintf(w, "%s\n", strings.Repeat("-", len(title)))
	for _, r := range topRows(c, limit) {
		fmt.Fprintf(w, "%8d  %s\n", r.Val, r.Key)
	}
	if len(c) == 0 {
		fmt.Fprintf(w, "       0  none\n")
	}
	fmt.Fprintln(w)
}

func printAreaBrowsers(w io.Writer, areaBrowsers map[string]counter, limit int) {
	fmt.Fprintf(w, "Browser + OS Breakdown by Major Area\n")
	fmt.Fprintf(w, "------------------------------------\n")
	for _, area := range topRows(flattenAreaTotals(areaBrowsers), limit) {
		fmt.Fprintf(w, "%s (%d)\n", area.Key, area.Val)
		for _, b := range topRows(areaBrowsers[area.Key], 8) {
			fmt.Fprintf(w, "  %8d  %s\n", b.Val, b.Key)
		}
	}
	if len(areaBrowsers) == 0 {
		fmt.Fprintf(w, "       0  none\n")
	}
	fmt.Fprintln(w)
}

func printOldestBrowserVersions(w io.Writer, versions counter, limit int) {
	fmt.Fprintf(w, "Oldest Known Browser Versions by Family - Real Users\n")
	fmt.Fprintf(w, "----------------------------------------------------\n")
	rows := make([]versionRow, 0, len(versions))
	for label, count := range versions {
		family, version, ok := splitKnownBrowserVersion(label)
		if !ok {
			continue
		}
		rows = append(rows, versionRow{
			Family:  family,
			Version: version,
			Count:   count,
			Label:   label,
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Family != rows[j].Family {
			return rows[i].Family < rows[j].Family
		}
		if cmp := compareVersion(rows[i].Version, rows[j].Version); cmp != 0 {
			return cmp < 0
		}
		return rows[i].Label < rows[j].Label
	})
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	for _, r := range rows {
		fmt.Fprintf(w, "%8d  %s\n", r.Count, r.Label)
	}
	if len(rows) == 0 {
		fmt.Fprintf(w, "       0  none\n")
	}
	fmt.Fprintln(w)
}

func printBrowserVersionDetails(w io.Writer, details map[string]*browserVersionDetail, limit int) {
	fmt.Fprintf(w, "Browser Version Detail - Real Users\n")
	fmt.Fprintf(w, "-----------------------------------\n")
	rows := sortedBrowserVersionDetails(details)
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	for _, detail := range rows {
		fmt.Fprintf(w, "%s  requests=%d unique_ips=%d first=%s last=%s\n",
			detailLabel(detail), detail.Requests, len(detail.IPCounts), formatTime(detail.FirstSeen), formatTime(detail.LastSeen))
		fmt.Fprintf(w, "          os:       %s\n", joinTop(detail.OSCounts, 4))
		fmt.Fprintf(w, "          urls:     %s\n", joinTop(detail.URLCounts, 5))
		fmt.Fprintf(w, "          ips:      %s\n", joinTop(detail.IPCounts, 5))
		fmt.Fprintf(w, "          statuses: %s\n", joinTop(detail.Statuses, 5))
	}
	if len(rows) == 0 {
		fmt.Fprintf(w, "       0  none\n")
	}
	fmt.Fprintln(w)
}

func sortedBrowserVersionDetails(details map[string]*browserVersionDetail) []*browserVersionDetail {
	rows := make([]*browserVersionDetail, 0, len(details))
	for _, detail := range details {
		rows = append(rows, detail)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Family != rows[j].Family {
			return rows[i].Family < rows[j].Family
		}
		if cmp := compareVersion(rows[i].Version, rows[j].Version); cmp != 0 {
			return cmp < 0
		}
		return detailLabel(rows[i]) < detailLabel(rows[j])
	})
	return rows
}

func detailLabel(detail *browserVersionDetail) string {
	return detail.Family + " " + detail.Version
}

func splitKnownBrowserVersion(label string) (string, string, bool) {
	for _, family := range []string{"Chrome", "Edge", "Firefox", "Opera", "Safari"} {
		prefix := family + " "
		if strings.HasPrefix(label, prefix) {
			version := strings.TrimPrefix(label, prefix)
			if version != "" && version != "unknown version" {
				return family, version, true
			}
		}
	}
	return "", "", false
}

func compareVersion(a, b string) int {
	ap := versionParts(a)
	bp := versionParts(b)
	max := len(ap)
	if len(bp) > max {
		max = len(bp)
	}
	for i := 0; i < max; i++ {
		av, bv := 0, 0
		if i < len(ap) {
			av = ap[i]
		}
		if i < len(bp) {
			bv = bp[i]
		}
		if av < bv {
			return -1
		}
		if av > bv {
			return 1
		}
	}
	return 0
}

func versionParts(version string) []int {
	raw := strings.FieldsFunc(version, func(r rune) bool {
		return r == '.' || r == '_'
	})
	parts := make([]int, 0, len(raw))
	for _, part := range raw {
		n, err := strconv.Atoi(part)
		if err != nil {
			parts = append(parts, 0)
			continue
		}
		parts = append(parts, n)
	}
	return parts
}

func flattenAreaTotals(areaBrowsers map[string]counter) counter {
	totals := counter{}
	for area, browsers := range areaBrowsers {
		for _, n := range browsers {
			totals[area] += n
		}
	}
	return totals
}

func printThreats(w io.Writer, ips map[string]*ipStats, limit int) {
	fmt.Fprintf(w, "Threat Source IPs\n")
	fmt.Fprintf(w, "-----------------\n")
	rows := make([]row, 0, len(ips))
	for ip, st := range ips {
		rows = append(rows, row{Key: ip, Val: st.ThreatScore})
	}
	sortRows(rows)
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	for _, r := range rows {
		st := ips[r.Key]
		fmt.Fprintf(w, "%8d  %s  suspicious=%d bot=%d first=%s last=%s\n",
			st.ThreatScore, r.Key, st.SuspiciousHits, st.BotHits, formatTime(st.FirstSeen), formatTime(st.LastSeen))
		fmt.Fprintf(w, "          reasons: %s\n", joinTop(st.Reasons, 4))
		fmt.Fprintf(w, "          paths:   %s\n", joinTop(st.TopPaths, 4))
	}
	if len(rows) == 0 {
		fmt.Fprintf(w, "       0  none\n")
	}
	fmt.Fprintln(w)
}

func topRows(c counter, limit int) []row {
	rows := make([]row, 0, len(c))
	for k, v := range c {
		rows = append(rows, row{Key: k, Val: v})
	}
	sortRows(rows)
	if limit > 0 && len(rows) > limit {
		return rows[:limit]
	}
	return rows
}

func sortRows(rows []row) {
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Val == rows[j].Val {
			return rows[i].Key < rows[j].Key
		}
		return rows[i].Val > rows[j].Val
	})
}

func joinTop(c counter, limit int) string {
	rows := topRows(c, limit)
	if len(rows) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(rows))
	for _, r := range rows {
		parts = append(parts, fmt.Sprintf("%s (%d)", r.Key, r.Val))
	}
	return strings.Join(parts, ", ")
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format(time.RFC3339)
}
