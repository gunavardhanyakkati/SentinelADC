package observability

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
)

// CORSMiddleware enforces Cross-Origin Resource Sharing policy using centralized CORSConfig.
//
// Security guarantees:
// - Never reflects arbitrary origins.
// - Never combines wildcard "*" with Access-Control-Allow-Credentials: true.
// - Emits Vary: Origin (and preflight Vary headers) when origin responses differ.
// - Rejects disallowed preflight requests (403) and omits CORS permission headers for disallowed origins.
func CORSMiddleware(cfg config.CORSConfig) func(http.Handler) http.Handler {
	if !cfg.Enabled {
		return func(next http.Handler) http.Handler { return next }
	}

	allowedOrigins := make(map[string]struct{}, len(cfg.AllowedOrigins))
	wildcard := false
	for _, o := range cfg.AllowedOrigins {
		trimmed := strings.TrimSpace(o)
		if trimmed == "" {
			continue
		}
		if trimmed == "*" {
			if !cfg.AllowCredentials {
				wildcard = true
			}
			continue
		}
		allowedOrigins[trimmed] = struct{}{}
	}

	allowedMethodsMap := make(map[string]struct{}, len(cfg.AllowedMethods))
	allowedMethodsList := make([]string, 0, len(cfg.AllowedMethods))
	for _, m := range cfg.AllowedMethods {
		upper := strings.ToUpper(strings.TrimSpace(m))
		if upper != "" {
			if _, seen := allowedMethodsMap[upper]; !seen {
				allowedMethodsMap[upper] = struct{}{}
				allowedMethodsList = append(allowedMethodsList, upper)
			}
		}
	}
	allowedMethodsHeader := strings.Join(allowedMethodsList, ", ")

	allowedHeadersMap := make(map[string]struct{}, len(cfg.AllowedHeaders))
	allowedHeadersList := make([]string, 0, len(cfg.AllowedHeaders))
	for _, h := range cfg.AllowedHeaders {
		trimmed := strings.TrimSpace(h)
		if trimmed != "" {
			lower := strings.ToLower(trimmed)
			if _, seen := allowedHeadersMap[lower]; !seen {
				allowedHeadersMap[lower] = struct{}{}
				allowedHeadersList = append(allowedHeadersList, trimmed)
			}
		}
	}
	allowedHeadersHeader := strings.Join(allowedHeadersList, ", ")

	exposedHeadersHeader := strings.Join(cfg.ExposedHeaders, ", ")
	maxAgeHeader := ""
	if cfg.MaxAge > 0 {
		maxAgeHeader = strconv.Itoa(cfg.MaxAge)
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !wildcard {
				appendVary(w.Header(), "Origin")
			}

			origin := strings.TrimSpace(r.Header.Get("Origin"))
			isPreflight := r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != ""

			originAllowed := false
			allowOriginValue := ""
			if origin != "" {
				if wildcard && !cfg.AllowCredentials {
					originAllowed = true
					allowOriginValue = "*"
				} else if _, ok := allowedOrigins[origin]; ok {
					originAllowed = true
					allowOriginValue = origin
				}
			}

			if isPreflight {
				appendVary(w.Header(), "Access-Control-Request-Method")
				appendVary(w.Header(), "Access-Control-Request-Headers")

				if !originAllowed {
					http.Error(w, "CORS origin not allowed", http.StatusForbidden)
					return
				}

				reqMethod := strings.ToUpper(strings.TrimSpace(r.Header.Get("Access-Control-Request-Method")))
				if _, ok := allowedMethodsMap[reqMethod]; !ok {
					http.Error(w, "CORS method not allowed", http.StatusForbidden)
					return
				}

				if reqHeaders := r.Header.Get("Access-Control-Request-Headers"); reqHeaders != "" {
					for _, rh := range strings.Split(reqHeaders, ",") {
						hdr := strings.ToLower(strings.TrimSpace(rh))
						if hdr == "" {
							continue
						}
						if _, ok := allowedHeadersMap[hdr]; !ok {
							http.Error(w, "CORS header not allowed", http.StatusForbidden)
							return
						}
					}
				}

				w.Header().Set("Access-Control-Allow-Origin", allowOriginValue)
				if cfg.AllowCredentials && allowOriginValue != "*" {
					w.Header().Set("Access-Control-Allow-Credentials", "true")
				}
				if allowedMethodsHeader != "" {
					w.Header().Set("Access-Control-Allow-Methods", allowedMethodsHeader)
				}
				if allowedHeadersHeader != "" {
					w.Header().Set("Access-Control-Allow-Headers", allowedHeadersHeader)
				}
				if maxAgeHeader != "" {
					w.Header().Set("Access-Control-Max-Age", maxAgeHeader)
				}
				w.WriteHeader(http.StatusNoContent)
				return
			}

			if originAllowed {
				w.Header().Set("Access-Control-Allow-Origin", allowOriginValue)
				if cfg.AllowCredentials && allowOriginValue != "*" {
					w.Header().Set("Access-Control-Allow-Credentials", "true")
				}
				if exposedHeadersHeader != "" {
					w.Header().Set("Access-Control-Expose-Headers", exposedHeadersHeader)
				}
			}

			next.ServeHTTP(w, r)
		})
	}
}

func appendVary(h http.Header, value string) {
	for _, existing := range h.Values("Vary") {
		for _, part := range strings.Split(existing, ",") {
			if strings.EqualFold(strings.TrimSpace(part), value) {
				return
			}
		}
	}
	h.Add("Vary", value)
}
