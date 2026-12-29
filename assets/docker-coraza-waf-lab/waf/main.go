package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/debuglog"
	txhttp "github.com/corazawaf/coraza/v3/http"
	"github.com/corazawaf/coraza/v3/types"
)

var (
	blockedRules  sync.Map
	wafLogFile    *os.File
	requestMu     sync.Mutex
	detectionOnly bool
)

type RuleInfo struct {
	RuleID   int
	Message  string
	Severity string
}

type contextKey string

const requestIDKey contextKey = "requestID"

func main() {
	backendURL := os.Getenv("BACKEND_URL")
	if backendURL == "" {
		backendURL = "http://localhost:3000"
	}

	proxyPort := os.Getenv("PROXY_PORT")
	if proxyPort == "" {
		proxyPort = "9090"
	}

	var err error
	if err = os.MkdirAll("/var/log/waf", 0755); err != nil {
		log.Printf("Warning: Could not create log dir: %v", err)
	}
	wafLogFile, err = os.OpenFile("/var/log/waf/waf.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		log.Printf("Warning: Could not open WAF log file: %v", err)
	}

	target, err := url.Parse(backendURL)
	if err != nil {
		log.Fatalf("Failed to parse backend URL: %v", err)
	}

	proxy := httputil.NewSingleHostReverseProxy(target)
	waf := createWAF()

	wafHandler := txhttp.WrapHandler(waf, proxy)
	handler := loggingMiddleware(wafHandler)

	fmt.Printf("Coraza WAF Proxy running on :%s\n", proxyPort)
	fmt.Printf("Forwarding to: %s\n", backendURL)

	log.Fatal(http.ListenAndServe(":"+proxyPort, handler))
}

func createWAF() coraza.WAF {
	var logger debuglog.Logger
	if wafLogFile != nil {
		logger = debuglog.Default().WithLevel(debuglog.LevelDebug).WithOutput(wafLogFile)
	} else {
		logger = debuglog.Default().WithLevel(debuglog.LevelDebug)
	}

	configPath := os.Getenv("WAF_CONFIG")
	if configPath == "" {
		configPath = "./coraza.conf"
	}
	configBytes, err := os.ReadFile(configPath)
	if err != nil {
		log.Fatal(err)
	}
	detectionOnly = strings.Contains(string(configBytes), "SecRuleEngine DetectionOnly")
	waf, err := coraza.NewWAF(
		coraza.NewWAFConfig().
			WithErrorCallback(logError).
			WithDebugLogger(logger).
			WithDirectivesFromFile(configPath),
	)
	if err != nil {
		log.Fatal(err)
	}
	return waf
}

func logError(mr types.MatchedRule) {
	uri := mr.URI()
	blockedRules.Store(uri, &RuleInfo{
		RuleID:   mr.Rule().ID(),
		Message:  mr.Message(),
		Severity: mr.Rule().Severity().String(),
	})
	logWAF("[MATCHED] Rule %d: %s [%s]\n", mr.Rule().ID(), mr.Message(), mr.Rule().Severity().String())
}

type responseWriter struct {
	http.ResponseWriter
	statusCode int
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}

func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The lab callback exposes the URI, so serialize requests before joining its rule to a request ID.
		requestMu.Lock()
		defer requestMu.Unlock()
		start := time.Now()
		uri := r.URL.String()
		requestID := r.Header.Get("X-TC28-Request-ID")

		logWAF("[REQ] %s %s | Content-Type: %s | Length: %d\n",
			r.Method, uri, r.Header.Get("Content-Type"), r.ContentLength)

		ctx := context.WithValue(r.Context(), requestIDKey, uri)
		r = r.WithContext(ctx)

		wrapped := &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}
		next.ServeHTTP(wrapped, r)

		duration := time.Since(start)

		var ruleInfo string
		matched := false
		ruleID := 0
		if info, ok := blockedRules.LoadAndDelete(uri); ok {
			ri := info.(*RuleInfo)
			label := "MATCHED"
			if !detectionOnly && wrapped.statusCode == http.StatusForbidden {
				label = "BLOCKED"
			}
			ruleInfo = fmt.Sprintf(" | %s by rule %d: %s", label, ri.RuleID, ri.Message)
			matched = true
			ruleID = ri.RuleID
		}
		if requestID != "" {
			action := "pass"
			if matched && !detectionOnly && wrapped.statusCode == http.StatusForbidden {
				action = "block"
			}
			event, _ := json.Marshal(map[string]interface{}{
				"event_type": "tc28-control", "request_id": requestID,
				"rule_matched": matched, "control_action": action,
				"enforcement_confirmed": matched && action == "block",
				"rule_id":               ruleID,
			})
			logWAF("%s\n", event)
		}

		logWAF("[RES] %s %s | %d | %v%s\n",
			r.Method, uri, wrapped.statusCode, duration, ruleInfo)
	})
}

func logWAF(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	fmt.Print(msg)
	if wafLogFile != nil {
		wafLogFile.WriteString(time.Now().Format("15:04:05") + " " + msg)
		wafLogFile.Sync()
	}
}
