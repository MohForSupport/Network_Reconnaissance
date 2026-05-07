package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"
)

type RunRequest struct {
	IP         string `json:"ip"`
	ASN        string `json:"asn"`
	CIDR       string `json:"cidr"`
	TargetType string `json:"targetType"`
	ScanType   string `json:"ScanType"`
	PortRange  string `json:"PortRange"`
	MaxHosts   int    `json:"MaxHosts"`
}

type RunResponse struct {
	Output string   `json:"output"`
	Error  string   `json:"error,omitempty"`
	CIDRs  []string `json:"cidrs,omitempty"`
	IPs    []string `json:"ips,omitempty"`
}

const (
	asnLookupTimeout    = 15 * time.Second
	asnWrapperTimeout   = 25 * time.Second
	cidrWrapperTimeout  = 30 * time.Second
	nmapWrapperTimeout  = 90 * time.Second
	defaultScanPortList = "7,9,13,21,22,23,25,26,37,53,79,80,81,88,106,110,111,113,119,135,139,143,144,179,199,389,427,443,444,445,465,513,514,515,543,544,548,554,587,631,646,873,990,993,995,1025,1026,1027,1028,1029,1110,1433,1720,1723,1755,1900,2000,2001,2049,2121,2717,3000,3128,3306,3389,3986,4899,5000,5009,5051,5060,5101,5190,5357,5432,5631,5666,5800,5900,6000,6001,6646,7070,8000,8008,8009,8080,8081,8443,8888,9100,9999,10000,32768,49152,49153,49154,49155,49156,49157"
)

func runASNToCIDRs(asn string) (string, []string, error) {

	fmt.Println("ASN lookup:", asn)
	input := strings.TrimSpace(asn)

	if input == "" {
		return "", nil, errors.New("input is empty")
	}

	cmd := exec.Command("go", "run", ".", "-asn="+input, "-timeout="+asnLookupTimeout.String())
	cmd.Dir = toolDir("asn2cidr")

	var stdoutStderr bytes.Buffer
	cmd.Stdout = &stdoutStderr
	cmd.Stderr = &stdoutStderr

	done := make(chan error, 1)
	go func() {
		done <- cmd.Run()
	}()

	select {
	case err := <-done:
		out := strings.TrimSpace(stdoutStderr.String())
		cidrs := splitCleanCIDRs(out)
		if err != nil || len(cidrs) == 0 {
			fallbackOut, fallbackCIDRs, fallbackErr := runRIPEStatASNToCIDRs(input)
			if fallbackErr == nil && len(fallbackCIDRs) > 0 {
				return fallbackOut, fallbackCIDRs, nil
			}
			if err != nil {
				return out, cidrs, fmt.Errorf("asn2cidr failed: %w; RIPEstat fallback failed: %v", err, fallbackErr)
			}
			return out, cidrs, fmt.Errorf("asn2cidr returned no IPv4 CIDR ranges; RIPEstat fallback failed: %v", fallbackErr)
		}
		return out, cidrs, nil
	case <-time.After(asnWrapperTimeout):
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		fallbackOut, fallbackCIDRs, fallbackErr := runRIPEStatASNToCIDRs(input)
		if fallbackErr == nil && len(fallbackCIDRs) > 0 {
			return fallbackOut, fallbackCIDRs, nil
		}
		return "", nil, fmt.Errorf("timeout running asn2cidr after %s; check connectivity to whois.radb.net:43. RIPEstat fallback failed: %v", asnWrapperTimeout, fallbackErr)
	}
}

func runRIPEStatASNToCIDRs(asn string) (string, []string, error) {
	asn = strings.TrimSpace(strings.ToUpper(asn))
	if asn == "" {
		return "", nil, errors.New("input is empty")
	}
	if !strings.HasPrefix(asn, "AS") {
		asn = "AS" + asn
	}

	endpoint := "https://stat.ripe.net/data/announced-prefixes/data.json?resource=" + url.QueryEscape(asn)
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Get(endpoint)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", nil, fmt.Errorf("RIPEstat returned HTTP %d", resp.StatusCode)
	}

	var parsed struct {
		Data struct {
			Prefixes []struct {
				Prefix string `json:"prefix"`
			} `json:"prefixes"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return "", nil, err
	}

	cidrs := make([]string, 0, len(parsed.Data.Prefixes))
	for _, prefix := range parsed.Data.Prefixes {
		cidr := strings.TrimSpace(prefix.Prefix)
		if isIPv4CIDR(cidr) {
			cidrs = append(cidrs, cidr)
		}
	}
	cidrs = uniqueStrings(cidrs)
	if len(cidrs) == 0 {
		return "", nil, fmt.Errorf("RIPEstat returned no IPv4 prefixes for %s", asn)
	}

	return strings.Join(cidrs, "\n"), cidrs, nil
}

func runCIDRToIPs(cidrText string, maxHosts int) (string, []string, error) {
	input := strings.TrimSpace(cidrText)
	if input == "" {
		return "", nil, errors.New("no CIDR ranges provided")
	}

	args := []string{"run", "."}
	if maxHosts > 0 {
		args = append(args, fmt.Sprintf("-limit=%d", maxHosts))
	}

	cmd := exec.Command("go", args...)
	cmd.Dir = toolDir("cidr2ips")
	cmd.Stdin = strings.NewReader(input)

	var stdoutStderr bytes.Buffer
	cmd.Stdout = &stdoutStderr
	cmd.Stderr = &stdoutStderr

	done := make(chan error, 1)
	go func() {
		done <- cmd.Run()
	}()

	select {
	case err := <-done:
		out := strings.TrimSpace(stdoutStderr.String())
		ips := splitCleanIPs(out)
		if err != nil {
			return out, ips, fmt.Errorf("cidr2ips failed: %w", err)
		}
		return out, ips, nil
	case <-time.After(cidrWrapperTimeout):
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		return "", nil, fmt.Errorf("timeout running cidr2ips after %s", cidrWrapperTimeout)
	}

}

func splitCleanLines(text string) []string {
	seen := make(map[string]struct{})
	lines := make([]string, 0)

	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if _, exists := seen[line]; exists {
			continue
		}
		seen[line] = struct{}{}
		lines = append(lines, line)
	}

	return lines
}

func splitCleanCIDRs(text string) []string {
	lines := splitCleanLines(text)
	cidrs := make([]string, 0, len(lines))
	for _, line := range lines {
		if isIPv4CIDR(line) {
			cidrs = append(cidrs, line)
		}
	}
	return uniqueStrings(cidrs)
}

func splitCIDRInput(text string) []string {
	parts := strings.FieldsFunc(text, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	})

	cidrs := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if isIPv4CIDR(part) {
			cidrs = append(cidrs, part)
		}
	}
	return uniqueStrings(cidrs)
}

func splitCleanIPs(text string) []string {
	lines := splitCleanLines(text)
	ips := make([]string, 0, len(lines))
	for _, line := range lines {
		addr, err := netip.ParseAddr(line)
		if err == nil && addr.Is4() {
			ips = append(ips, line)
		}
	}
	return uniqueStrings(ips)
}

func isIPv4CIDR(value string) bool {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
	return err == nil && prefix.Addr().Is4()
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

func toolDir(name string) string {
	for _, candidate := range []string{name, "../" + name} {
		info, err := os.Stat(candidate)
		if err == nil && info.IsDir() {
			return candidate
		}
	}

	return "../" + name
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// For development:
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")

		// If browser sends preflight, end it quickly:
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func runHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "use POST", http.StatusMethodNotAllowed)
		return
	}

	var req RunRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}

	targetType := strings.ToLower(strings.TrimSpace(req.TargetType))
	targetASN := strings.TrimSpace(req.ASN)
	targetCIDR := strings.TrimSpace(req.CIDR)
	if targetASN == "" && targetCIDR == "" {
		if targetType == "cidr" {
			targetCIDR = strings.TrimSpace(req.IP)
		} else {
			targetASN = strings.TrimSpace(req.IP)
		}
	}

	var cidrOutput string
	var cidrs []string
	var err error

	if targetType == "cidr" || targetCIDR != "" {
		cidrs = splitCIDRInput(targetCIDR)
		if len(cidrs) == 0 {
			resp := RunResponse{Error: "no valid IPv4 CIDR ranges provided"}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		cidrOutput = strings.Join(cidrs, "\n")
	} else {
		cidrOutput, cidrs, err = runASNToCIDRs(targetASN)
		if err != nil {
			resp := RunResponse{
				Output: cidrOutput,
				Error:  err.Error(),
				CIDRs:  cidrs,
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
	}

	resp := RunResponse{
		Output: cidrOutput,
		CIDRs:  cidrs,
	}

	ipOutput, ips, err := runCIDRToIPs(cidrOutput, req.MaxHosts)
	resp.Output = ipOutput
	resp.IPs = ips
	if err != nil {
		resp.Error = err.Error()
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func portScannerHandler(w http.ResponseWriter, r *http.Request) {
	// CHANGE 1: Allow POST or GET methods (or just handle the expected method)
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var ip string
	var scanType string
	var portRange string

	// CHANGE 2: Determine where to read the IP from (query params for GET, body for POST)
	if r.Method == http.MethodGet {
		ip = strings.TrimSpace(r.URL.Query().Get("ip"))
		scanType = strings.TrimSpace(r.URL.Query().Get("ScanType"))
		portRange = strings.TrimSpace(r.URL.Query().Get("PortRange"))

	} else { // Assume POST if it's not a GET request
		var req RunRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid JSON body format", http.StatusBadRequest)
			return
		}
		ip = strings.TrimSpace(req.IP)
		scanType = strings.TrimSpace(req.ScanType)
		portRange = strings.TrimSpace(req.PortRange)
	}

	fmt.Println("Port scan request for IP:", ip)
	fmt.Println("Scan Type:", scanType)
	fmt.Println("Port Range:", portRange)

	if ip == "" {
		http.Error(w, "missing 'ip' identifier", http.StatusBadRequest)
		return
	}

	output, err := runPortScanner(ip, scanType, portRange)
	resp := RunResponse{Output: output}
	if err != nil {
		resp.Error = err.Error()
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func runPortScanner(ip string, scantype string, portrange string) (string, error) {

	fmt.Println("Port scan target:", ip)
	fmt.Println("Port scan target:", scantype)
	fmt.Println("Port scan target:", portrange)

	portrange = strings.TrimSpace(portrange)
	if portrange == "" || strings.EqualFold(portrange, "top100") || strings.EqualFold(portrange, "common100") {
		portrange = defaultScanPortList
	}

	if _, err := exec.LookPath("nmap"); err != nil {
		return runLocalPortScanner(ip, scantype, portrange)
	}

	return runNmapPortScanner(ip, scantype, portrange)
}

func runNmapPortScanner(ip string, scantype string, portrange string) (string, error) {
	args := []string{"-sT"}

	if scantype == "Standard (T3)" {
		args = append(args, "-T3")
	} else if scantype == "Aggressive (T4)" {
		args = append(args, "-T4")
	} else {
		args = append(args, "-T1")
	}

	args = append(args, "-p", portrange, ip)

	cmd := exec.Command("nmap", args...)
	return runTimedCommand(cmd, nmapWrapperTimeout, "nmap")
}

func runLocalPortScanner(ip string, scantype string, portrange string) (string, error) {
	timeoutSeconds := "2"
	threads := "100"

	if scantype == "Aggressive (T4)" {
		timeoutSeconds = "1"
		threads = "200"
	} else if scantype == "Stealth (T1)" {
		timeoutSeconds = "5"
		threads = "40"
	}

	cmd := exec.Command(
		"go", "run", ".",
		"-host", ip,
		"-ports", portrange,
		"-timeout", timeoutSeconds,
		"-threads", threads,
		"-host-threads", "1",
	)
	cmd.Dir = toolDir("portScanner")

	return runTimedCommand(cmd, nmapWrapperTimeout, "local portScanner")
}

func runTimedCommand(cmd *exec.Cmd, timeout time.Duration, label string) (string, error) {
	var stdoutStderr bytes.Buffer
	cmd.Stdout = &stdoutStderr
	cmd.Stderr = &stdoutStderr

	done := make(chan error, 1)
	go func() {
		done <- cmd.Run()
		fmt.Println(done)
	}()

	select {
	case err := <-done:
		out := strings.TrimSpace(stdoutStderr.String())
		if err != nil {
			return out, fmt.Errorf("%s failed: %w", label, err)
		}
		return out, nil
	case <-time.After(timeout):
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		return "", fmt.Errorf("timeout running %s after %s", label, timeout)
	}
}

func main() {
	mux := http.NewServeMux()
	mux.Handle("/run", withCORS(http.HandlerFunc(runHandler)))
	mux.Handle("/portScanner", withCORS(http.HandlerFunc(portScannerHandler)))
	mux.Handle("/api/ai", withCORS(http.HandlerFunc(aiHandler)))

	port := strings.TrimSpace(os.Getenv("PORT"))
	if port == "" {
		port = "8090"
	}
	addr := ":" + port

	fmt.Println("Server listening on http://localhost:" + port)
	if err := http.ListenAndServe(addr, mux); err != nil {
		fmt.Println("server error:", err)
	}
}

func aiHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, "POST required", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Prompt string `json:"prompt"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	req.Prompt = strings.TrimSpace(req.Prompt)
	if req.Prompt == "" {
		writeError(w, "Prompt is empty", http.StatusBadRequest)
		return
	}

	reply, err := requestLocalAI(req.Prompt)
	if err != nil {
		writeError(w, "AI service unavailable: "+err.Error(), http.StatusServiceUnavailable)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"reply": reply,
	})
}

func requestLocalAI(prompt string) (string, error) {
	model := strings.TrimSpace(os.Getenv("SENTINEL_AI_MODEL"))
	if model == "" {
		model = "google/gemma-4-e4b"
	}

	baseURL := strings.TrimRight(strings.TrimSpace(os.Getenv("SENTINEL_AI_URL")), "/")
	if baseURL == "" {
		baseURL = "http://127.0.0.1:1234"
	}

	client := &http.Client{Timeout: 20 * time.Second}

	reply, openAIErr := requestOpenAICompatibleAI(client, baseURL, model, prompt)
	if openAIErr == nil && strings.TrimSpace(reply) != "" {
		return strings.TrimSpace(reply), nil
	}

	reply, legacyErr := requestLegacyLocalAI(client, baseURL, model, prompt)
	if legacyErr == nil && strings.TrimSpace(reply) != "" {
		return strings.TrimSpace(reply), nil
	}

	if openAIErr != nil && legacyErr != nil {
		return "", fmt.Errorf("OpenAI-compatible endpoint failed (%v); legacy endpoint failed (%v)", openAIErr, legacyErr)
	}

	return "", errors.New("AI returned an empty reply")
}

func requestOpenAICompatibleAI(client *http.Client, baseURL, model, prompt string) (string, error) {
	payload := map[string]interface{}{
		"model":       model,
		"temperature": 0.2,
		"stream":      false,
		"messages": []map[string]string{
			{
				"role":    "system",
				"content": "You generate concise cybersecurity report enrichment. Use only supplied evidence.",
			},
			{
				"role":    "user",
				"content": prompt,
			},
		},
	}

	bodyBytes, err := postJSON(client, baseURL+"/v1/chat/completions", payload)
	if err != nil {
		return "", err
	}

	var response struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
			Text string `json:"text"`
		} `json:"choices"`
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}

	if err := json.Unmarshal(bodyBytes, &response); err != nil {
		return "", fmt.Errorf("parse OpenAI-compatible AI response: %w", err)
	}
	if response.Error.Message != "" {
		return "", errors.New(response.Error.Message)
	}
	if len(response.Choices) == 0 {
		return "", errors.New("no choices in AI response")
	}

	reply := strings.TrimSpace(response.Choices[0].Message.Content)
	if reply == "" {
		reply = strings.TrimSpace(response.Choices[0].Text)
	}
	if reply == "" {
		return "", errors.New("empty AI choice")
	}
	return reply, nil
}

func requestLegacyLocalAI(client *http.Client, baseURL, model, prompt string) (string, error) {
	payload := map[string]interface{}{
		"model": model,
		"input": prompt,
	}

	bodyBytes, err := postJSON(client, baseURL+"/api/v1/chat", payload)
	if err != nil {
		return "", err
	}

	var response struct {
		Reply  string `json:"reply"`
		Output []struct {
			Type    string `json:"type"`
			Content string `json:"content"`
		} `json:"output"`
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}

	if err := json.Unmarshal(bodyBytes, &response); err != nil {
		return "", fmt.Errorf("parse legacy AI response: %w", err)
	}
	if response.Error.Message != "" {
		return "", errors.New(response.Error.Message)
	}

	reply := strings.TrimSpace(response.Reply)
	if reply == "" && len(response.Output) > 0 {
		reply = strings.TrimSpace(response.Output[0].Content)
	}
	if reply == "" {
		return "", errors.New("empty legacy AI response")
	}
	return reply, nil
}

func postJSON(client *http.Client, endpoint string, payload interface{}) ([]byte, error) {
	jsonData, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}

	resp, err := client.Post(endpoint, "application/json", bytes.NewBuffer(jsonData))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%s returned %s: %s", endpoint, resp.Status, strings.TrimSpace(string(bodyBytes)))
	}

	return bodyBytes, nil
}

func legacyAIHandlerForReference(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, "POST required", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Prompt string `json:"prompt"`
	}

	err := json.NewDecoder(r.Body).Decode(&req)
	if err != nil {
		writeError(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	req.Prompt = strings.TrimSpace(req.Prompt)
	if req.Prompt == "" {
		writeError(w, "Prompt is empty", http.StatusBadRequest)
		return
	}

	// ✅ Build request
	jsonData, err := json.Marshal(map[string]interface{}{
		"model": "google/gemma-4-e4b",
		"input": req.Prompt,
	})

	if err != nil {
		writeError(w, "Failed to encode request", 500)
		return
	}

	// ✅ Send to LM Studio
	resp, err := http.Post(
		"http://127.0.0.1:1234/api/v1/chat",
		"application/json",
		bytes.NewBuffer(jsonData),
	)
	if err != nil {
		writeError(w, "Failed to connect to AI", 500)
		return
	}
	defer resp.Body.Close()

	// ✅ Read raw response
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		writeError(w, "Failed to read AI response", 500)
		return
	}

	fmt.Println("LM Studio RAW:", string(bodyBytes))

	// ✅ Correct parsing for YOUR model
	var lmResponse struct {
		Output []struct {
			Type    string `json:"type"`
			Content string `json:"content"`
		} `json:"output"`
	}

	err = json.Unmarshal(bodyBytes, &lmResponse)
	if err != nil {
		writeError(w, "Failed to parse AI response", 500)
		return
	}

	reply := ""
	if len(lmResponse.Output) > 0 {
		reply = lmResponse.Output[0].Content
	}

	// ✅ Return JSON to frontend
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"reply": reply,
	})
}

// func aiHandler(w http.ResponseWriter, r *http.Request) {
// 	if r.Method != http.MethodPost {
// 		writeError(w, "POST required", http.StatusMethodNotAllowed)
// 		return
// 	}

// 	var req struct {
// 		Prompt string `json:"prompt"`
// 	}

// 	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
// 		writeError(w, "Invalid JSON", http.StatusBadRequest)
// 		return
// 	}

// 	req.Prompt = strings.TrimSpace(req.Prompt)
// 	if req.Prompt == "" {
// 		writeError(w, "Prompt is empty", http.StatusBadRequest)
// 		return
// 	}

// 	// 🔐 Get API key securely
// 	apiKey := os.Getenv("OPENAI_API_KEY")
// 	if apiKey == "" {
// 		writeError(w, "API key not set", 500)
// 		return
// 	}

// 	// ✅ Build request body
// 	jsonData, err := json.Marshal(map[string]interface{}{
// 		"model": "gpt-4.1-mini",
// 		"messages": []map[string]string{
// 			{
// 				"role":    "user",
// 				"content": req.Prompt,
// 			},
// 		},
// 	})
// 	if err != nil {
// 		writeError(w, "Failed to encode request", 500)
// 		return
// 	}

// 	// ✅ Create request
// 	request, err := http.NewRequest(
// 		"POST",
// 		"https://api.openai.com/v1/chat/completions",
// 		bytes.NewBuffer(jsonData),
// 	)
// 	if err != nil {
// 		writeError(w, "Failed to create request", 500)
// 		return
// 	}

// 	request.Header.Set("Content-Type", "application/json")
// 	request.Header.Set("Authorization", "Bearer "+apiKey)

// 	client := &http.Client{}
// 	resp, err := client.Do(request)
// 	if err != nil {
// 		writeError(w, "Failed to connect to AI", 500)
// 		return
// 	}
// 	defer resp.Body.Close()

// 	// ❗ Handle non-200 responses
// 	if resp.StatusCode != http.StatusOK {
// 		body, _ := io.ReadAll(resp.Body)
// 		writeError(w, "AI API error: "+string(body), resp.StatusCode)
// 		return
// 	}

// 	// ✅ Parse response
// 	var aiResponse struct {
// 		Choices []struct {
// 			Message struct {
// 				Content string `json:"content"`
// 			} `json:"message"`
// 		} `json:"choices"`
// 	}

// 	if err := json.NewDecoder(resp.Body).Decode(&aiResponse); err != nil {
// 		writeError(w, "Failed to parse AI response", 500)
// 		return
// 	}

// 	reply := ""
// 	if len(aiResponse.Choices) > 0 {
// 		reply = aiResponse.Choices[0].Message.Content
// 	}

// 	// ✅ Send response
// 	w.Header().Set("Content-Type", "application/json")
// 	json.NewEncoder(w).Encode(map[string]string{
// 		"reply": reply,
// 	})
// }

func writeError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{
		"error": msg,
	})
}
