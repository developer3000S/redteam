package cli

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// labProfile describes a bundled, intentionally-vulnerable target that
// `scan --lab` can spin up on localhost. Every profile is legal to attack,
// binds only to loopback, and is torn down when the scan finishes.
type labProfile struct {
	name     string // --lab-target value, e.g. "juiceshop"
	display  string // human-facing name for logs
	compose  string // docker-compose contents (kept in sync with deploy/lab/)
	target   string // URL the swarm scans
	scope    string // scope string passed to the swarm
	readyURL string // GET this and expect 200 once the target is ready
	// upTimeout bounds `docker compose up` (image pull + container start);
	// readyTimeout bounds the readiness poll that follows.
	upTimeout    time.Duration
	readyTimeout time.Duration
	// note is an optional one-line heads-up printed before boot (resources,
	// expected boot time). Empty means no note.
	note string
}

// labCompose is OWASP Juice Shop, the canonical modern vulnerable web app —
// a single Node container. Kept in sync with the human-facing copy at
// deploy/lab/docker-compose.yml.
const labCompose = `services:
  juice-shop:
    image: bkimminich/juice-shop:latest
    container_name: pentestswarm-lab-juiceshop
    ports:
      - "3000:3000"
`

// labCrapiCompose is OWASP crAPI (completely ridiculous API): a realistic,
// multi-container service mesh — identity/community/workshop/chatbot APIs, an
// nginx web tier on :8888, Postgres, MongoDB, ChromaDB, MailHog, and an API
// gateway. Vendored from OWASP/crAPI (main) and kept in sync with
// deploy/lab/crapi/docker-compose.yml. Needs ~4GB RAM free and a few minutes
// to boot on first run.
//
// One deliberate change from upstream: the hardcoded `container_name:` values
// (mongodb, postgresdb, chromadb, mailhog, api.mypremiumdealership.com, …) are
// removed so Compose namespaces the real container names under the per-run
// project (pentestswarm-lab-<hash>). Those generic global names collide with
// any pre-existing container on a shared dev machine and abort the boot.
// Inter-service DNS is unaffected: every hostname crAPI references is also a
// Compose *service* key, and service keys resolve on the network regardless.
const labCrapiCompose = `# Vendored from OWASP/crAPI (main), deploy/docker/docker-compose.yml.
# Licensed under the Apache License, Version 2.0.
services:

  crapi-identity:
    image: crapi/crapi-identity:${VERSION:-latest}
    volumes:
      - ./keys:/app/keys
    environment:
      - LOG_LEVEL=${LOG_LEVEL:-INFO}
      - DB_NAME=crapi
      - DB_USER=admin
      - DB_PASSWORD=crapisecretpassword
      - DB_HOST=postgresdb
      - DB_PORT=5432
      - SERVER_PORT=${IDENTITY_SERVER_PORT:-8080}
      - ENABLE_SHELL_INJECTION=${ENABLE_SHELL_INJECTION:-false}
      - JWT_SECRET=crapi
      - MAILHOG_HOST=mailhog
      - MAILHOG_PORT=1025
      - MAILHOG_DOMAIN=example.com
      - SMTP_HOST=smtp.example.com
      - SMTP_PORT=587
      - SMTP_EMAIL=user@example.com
      - SMTP_PASS=xxxxxxxxxxxxxx
      - SMTP_FROM=no-reply@example.com
      - SMTP_AUTH=true
      - SMTP_STARTTLS=true
      - JWT_EXPIRATION=604800000
      - ENABLE_LOG4J=${ENABLE_LOG4J:-false}
      - API_GATEWAY_URL=https://api.mypremiumdealership.com
      - TLS_ENABLED=${TLS_ENABLED:-false}
      - TLS_KEYSTORE_TYPE=PKCS12
      - TLS_KEYSTORE=classpath:certs/server.p12
      - TLS_KEYSTORE_PASSWORD=passw0rd
      - TLS_KEY_PASSWORD=passw0rd
      - TLS_KEY_ALIAS=identity
    depends_on:
      postgresdb:
        condition: service_healthy
      mongodb:
        condition: service_healthy
      mailhog:
        condition: service_healthy
    healthcheck:
      test: /app/health.sh
      interval: 15s
      timeout: 15s
      retries: 15
    deploy:
      resources:
        limits:
          cpus: '0.8'
          memory: 384M

  crapi-community:
    image: crapi/crapi-community:${VERSION:-latest}
    environment:
      - LOG_LEVEL=${LOG_LEVEL:-INFO}
      - IDENTITY_SERVICE=crapi-identity:${IDENTITY_SERVER_PORT:-8080}
      - DB_NAME=crapi
      - DB_USER=admin
      - DB_PASSWORD=crapisecretpassword
      - DB_HOST=postgresdb
      - DB_PORT=5432
      - SERVER_PORT=${COMMUNITY_SERVER_PORT:-8087}
      - MONGO_DB_HOST=mongodb
      - MONGO_DB_PORT=27017
      - MONGO_DB_USER=admin
      - MONGO_DB_PASSWORD=crapisecretpassword
      - MONGO_DB_NAME=crapi
      - TLS_ENABLED=${TLS_ENABLED:-false}
      - TLS_CERTIFICATE=certs/server.crt
      - TLS_KEY=certs/server.key
    depends_on:
      postgresdb:
        condition: service_healthy
      mongodb:
        condition: service_healthy
      crapi-identity:
        condition: service_healthy
    healthcheck:
      test: /app/health.sh
      interval: 15s
      timeout: 15s
      retries: 15
    deploy:
      resources:
        limits:
          cpus: '0.3'
          memory: 192M

  crapi-workshop:
    image: crapi/crapi-workshop:${VERSION:-latest}
    environment:
      - LOG_LEVEL=${LOG_LEVEL:-INFO}
      - IDENTITY_SERVICE=crapi-identity:${IDENTITY_SERVER_PORT:-8080}
      - DB_NAME=crapi
      - DB_USER=admin
      - DB_PASSWORD=crapisecretpassword
      - DB_HOST=postgresdb
      - DB_PORT=5432
      - SERVER_PORT=${WORKSHOP_SERVER_PORT:-8000}
      - MONGO_DB_HOST=mongodb
      - MONGO_DB_PORT=27017
      - MONGO_DB_USER=admin
      - MONGO_DB_PASSWORD=crapisecretpassword
      - MONGO_DB_NAME=crapi
      - SECRET_KEY=crapi
      - API_GATEWAY_URL=https://api.mypremiumdealership.com
      - TLS_ENABLED=${TLS_ENABLED:-false}
      - TLS_CERTIFICATE=certs/server.crt
      - TLS_KEY=certs/server.key
      - FILES_LIMIT=1000
    depends_on:
      postgresdb:
        condition: service_healthy
      mongodb:
        condition: service_healthy
      crapi-identity:
        condition: service_healthy
      crapi-community:
        condition: service_healthy
    healthcheck:
      test: /app/health.sh
      interval: 15s
      timeout: 15s
      retries: 15
    deploy:
      resources:
        limits:
          cpus: '0.3'
          memory: 128M

  crapi-chatbot:
    image: crapi/crapi-chatbot:${VERSION:-latest}
    environment:
      - TLS_ENABLED=${TLS_ENABLED:-false}
      - SERVER_PORT=${CHATBOT_SERVER_PORT:-5002}
      - WEB_SERVICE=crapi-web
      - IDENTITY_SERVICE=crapi-identity:${IDENTITY_SERVER_PORT:-8080}
      - DB_NAME=crapi
      - DB_USER=admin
      - DB_PASSWORD=crapisecretpassword
      - DB_HOST=postgresdb
      - DB_PORT=5432
      - MONGO_DB_HOST=mongodb
      - MONGO_DB_PORT=27017
      - MONGO_DB_USER=admin
      - MONGO_DB_PASSWORD=crapisecretpassword
      - MONGO_DB_NAME=crapi
      - API_USER=admin@example.com
      - API_PASSWORD=Admin!123
      - OPENAPI_SPEC=/app/resources/crapi-openapi-spec.json
      - DEFAULT_MODEL=gpt-4o-mini
      - CHROMA_HOST=chromadb
      - CHROMA_PORT=8000
    depends_on:
      mongodb:
        condition: service_healthy
      crapi-identity:
        condition: service_healthy
      chromadb:
        condition: service_healthy

  crapi-web:
    image: crapi/crapi-web:${VERSION:-latest}
    ports:
      - "${LISTEN_IP:-127.0.0.1}:8888:80"
      - "${LISTEN_IP:-127.0.0.1}:30080:80"
      - "${LISTEN_IP:-127.0.0.1}:8443:443"
      - "${LISTEN_IP:-127.0.0.1}:30443:443"
    environment:
      - COMMUNITY_SERVICE=crapi-community:${COMMUNITY_SERVER_PORT:-8087}
      - IDENTITY_SERVICE=crapi-identity:${IDENTITY_SERVER_PORT:-8080}
      - WORKSHOP_SERVICE=crapi-workshop:${WORKSHOP_SERVER_PORT:-8000}
      - CHATBOT_SERVICE=crapi-chatbot:${CHATBOT_SERVER_PORT:-5002}
      - MAILHOG_WEB_SERVICE=mailhog:8025
      - TLS_ENABLED=${TLS_ENABLED:-false}
    depends_on:
      crapi-community:
        condition: service_healthy
      crapi-identity:
        condition: service_healthy
      crapi-workshop:
        condition: service_healthy
    healthcheck:
      test: curl 0.0.0.0:80/health
      interval: 15s
      timeout: 15s
      retries: 15
    deploy:
      resources:
        limits:
          cpus: '0.3'
          memory: 128M

  postgresdb:
    image: 'postgres:14'
    command: ["postgres", "-c", "max_connections=500"]
    environment:
      POSTGRES_USER: admin
      POSTGRES_PASSWORD: crapisecretpassword
      POSTGRES_DB: crapi
    healthcheck:
      test: [ "CMD-SHELL", "pg_isready" ]
      interval: 15s
      timeout: 15s
      retries: 15
    volumes:
      - postgresql-data:/var/lib/postgresql/data/
    deploy:
      resources:
        limits:
          cpus: '0.5'
          memory: 256M

  mongodb:
    image: 'mongo:4.4'
    environment:
      MONGO_INITDB_ROOT_USERNAME: admin
      MONGO_INITDB_ROOT_PASSWORD: crapisecretpassword
    healthcheck:
      test: echo 'db.runCommand("ping").ok' | mongo mongodb:27017/test --quiet
      interval: 15s
      timeout: 15s
      retries: 15
      start_period: 20s
    volumes:
      - mongodb-data:/data/db
    deploy:
      resources:
        limits:
          cpus: '0.3'
          memory: 128M

  chromadb:
    image: 'chromadb/chroma:latest'
    environment:
      IS_PERSISTENT: 'TRUE'
    healthcheck:
      test: [ "CMD", "/bin/bash", "-c", "cat < /dev/null > /dev/tcp/localhost/8000" ]
      interval: 15s
      timeout: 15s
      retries: 15
      start_period: 20s
    volumes:
      - chromadb-data:/data

  mailhog:
    user: root
    image: crapi/mailhog:${VERSION:-latest}
    environment:
      MH_MONGO_URI: admin:crapisecretpassword@mongodb:27017
      MH_STORAGE: mongodb
    ports:
      - "${LISTEN_IP:-127.0.0.1}:8025:8025"
    healthcheck:
      test: [ "CMD", "nc", "-z", "localhost", "8025" ]
      interval: 15s
      timeout: 15s
      retries: 15
    deploy:
      resources:
        limits:
          cpus: '0.3'
          memory: 128M

  api.mypremiumdealership.com:
    image: crapi/gateway-service:${VERSION:-latest}
    healthcheck:
      test: bash -c 'echo -n "GET / HTTP/1.1\n\n" > /dev/tcp/127.0.0.1/443'
      interval: 15s
      timeout: 15s
      retries: 15
      start_period: 15s
    deploy:
      resources:
        limits:
          cpus: '0.1'
          memory: 50M

volumes:
  mongodb-data:
  postgresql-data:
  chromadb-data:
`

// labVampiCompose is VAmPI (Vulnerable API), erev0s' intentionally-vulnerable
// Flask REST API built to demonstrate the OWASP API Security Top 10 — BOLA,
// excessive data exposure, mass assignment, injection, and broken
// authentication among them. A single lightweight container serving on
// :5000. Kept in sync with deploy/lab/vampi/docker-compose.yml.
const labVampiCompose = `services:
  vampi:
    image: erev0s/vampi:latest
    environment:
      - VULNERABLE=1
    ports:
      - "127.0.0.1:5000:5000"
`

// labDvgaCompose is DVGA (Damn Vulnerable GraphQL Application), dolevf's
// intentionally-vulnerable GraphQL API — introspection left enabled,
// injection (OS command and SQL), denial-of-service via unbounded/nested
// queries, stored XSS, and broken access control among its planted flaws. A
// single lightweight container serving on :5013 with its GraphQL endpoint at
// /graphql. Kept in sync with deploy/lab/dvga/docker-compose.yml.
const labDvgaCompose = `services:
  dvga:
    image: dolevf/dvga:latest
    environment:
      - WEB_HOST=0.0.0.0
    ports:
      - "127.0.0.1:5013:5013"
`

// labDvwaCompose is DVWA (Damn Vulnerable Web Application), digininja's classic
// PHP/MySQL teaching app — SQL injection, command injection, file upload, XSS,
// CSRF, file inclusion and more, each at an adjustable security level. The
// maintained official image bundles PHP + MySQL in one container serving on
// :80. Kept in sync with deploy/lab/dvwa/docker-compose.yml. Log in with
// admin/password and (first run) click "Create / Reset Database" at /setup.php.
const labDvwaCompose = `services:
  dvwa:
    image: ghcr.io/digininja/dvwa:latest
    ports:
      - "127.0.0.1:8081:80"
`

// labWebGoatCompose is OWASP WebGoat, the Spring-Boot lessons app covering a
// broad span of web flaws (injection, auth, access control, XXE, deserialization,
// SSRF, JWT). WEBGOAT_HOST=0.0.0.0 is required so the server binds beyond the
// container's loopback and the published port works. Boots slowly (Spring). The
// app is served under /WebGoat. Kept in sync with deploy/lab/webgoat/docker-compose.yml.
const labWebGoatCompose = `services:
  webgoat:
    image: webgoat/webgoat:latest
    environment:
      - WEBGOAT_HOST=0.0.0.0
      - WEBWOLF_HOST=0.0.0.0
    ports:
      - "127.0.0.1:8082:8080"
`

// labBwappCompose is bWAPP (buggy web application), a PHP/MySQL app with 100+
// documented bugs across the OWASP Top 10. The all-in-one community image bundles
// Apache+PHP+MySQL on :80. First run needs a one-time DB install at /install.php
// (login bee/bug). Kept in sync with deploy/lab/bwapp/docker-compose.yml.
const labBwappCompose = `services:
  bwapp:
    image: raesene/bwapp:latest
    ports:
      - "127.0.0.1:8084:80"
`

// labMutillidaeCompose is OWASP Mutillidae II, a PHP app with deliberately
// vulnerable pages for the OWASP Top 10, each selectable at a chosen security
// level. The citizenstig/nowasp all-in-one image serves on :80; first run
// initializes its DB at /set-up-database.php. Kept in sync with
// deploy/lab/mutillidae/docker-compose.yml.
const labMutillidaeCompose = `services:
  mutillidae:
    image: citizenstig/nowasp:latest
    ports:
      - "127.0.0.1:8085:80"
`

// labTiredfulCompose is Tiredful API (payatu), a Django REST Framework app that
// teaches API flaws — IDOR/BOLA on resource-by-id routes, information disclosure,
// broken access control, SQL injection and JWT scenarios — with its API under
// /api/v1/. The insecureapps/tiredful-api image is a self-contained single
// container (SQLite-backed, gunicorn on :8000), so it needs no linked database.
// Kept in sync with deploy/lab/tiredful/docker-compose.yml.
const labTiredfulCompose = `services:
  tiredful:
    image: insecureapps/tiredful-api:latest
    ports:
      - "127.0.0.1:8000:8000"
`

// labNodeGoatCompose is OWASP NodeGoat (Express/MongoDB), the Top-10-in-Node
// teaching app. The rbrayner/nodegoat image is multi-arch (native arm64 + amd64)
// and reads its Mongo URL from MONGODB_URI, so it pairs with a one-container
// Mongo named nodegoat-db. Three details make the boot deterministic: the Mongo
// healthcheck gates app start (the app's old mongodb-core driver does not retry
// a first-connect failure), restart:on-failure is a belt-and-braces net, and the
// explicit `node server.js` command overrides the image's bare `node` default
// (which would otherwise drop into a REPL and never launch the app). Mongo 4.4
// is pinned because its legacy `mongo` shell is what the healthcheck invokes.
// Kept in sync with deploy/lab/nodegoat/docker-compose.yml.
const labNodeGoatCompose = `services:
  nodegoat-db:
    image: mongo:4.4
    healthcheck:
      test: ["CMD", "mongo", "--eval", "db.runCommand('ping').ok"]
      interval: 5s
      timeout: 5s
      retries: 20
  nodegoat:
    image: rbrayner/nodegoat:latest
    environment:
      - MONGODB_URI=mongodb://nodegoat-db:27017/nodegoat
    # Seed the DB (users 1-3, the counters collection) before starting, else
    # the signup handler dereferences a null counter and crashes. Idempotent,
    # so safe on every (re)start.
    command: ["sh", "-c", "node artifacts/db-reset.js && node server.js"]
    restart: on-failure
    depends_on:
      nodegoat-db:
        condition: service_healthy
    ports:
      - "127.0.0.1:4000:4000"
`

// labProfiles maps a --lab-target value to its bundled target definition.
var labProfiles = map[string]labProfile{
	"juiceshop": {
		name:         "juiceshop",
		display:      "OWASP Juice Shop",
		compose:      labCompose,
		target:       "http://localhost:3000",
		scope:        "127.0.0.1/32,localhost",
		readyURL:     "http://localhost:3000/rest/admin/application-version",
		upTimeout:    6 * time.Minute,
		readyTimeout: 4 * time.Minute,
	},
	"crapi": {
		name:         "crapi",
		display:      "OWASP crAPI (multi-container API mesh)",
		compose:      labCrapiCompose,
		target:       "http://localhost:8888",
		scope:        "127.0.0.1/32,localhost",
		readyURL:     "http://localhost:8888/health",
		upTimeout:    15 * time.Minute,
		readyTimeout: 8 * time.Minute,
		note:         "crAPI runs ~10 containers — give it ~4GB RAM free and a few minutes on first run",
	},
	"vampi": {
		name:         "vampi",
		display:      "VAmPI (Vulnerable API)",
		compose:      labVampiCompose,
		target:       "http://localhost:5000",
		scope:        "127.0.0.1/32,localhost",
		readyURL:     "http://localhost:5000/createdb",
		upTimeout:    5 * time.Minute,
		readyTimeout: 3 * time.Minute,
	},
	"dvga": {
		name:         "dvga",
		display:      "DVGA (Damn Vulnerable GraphQL Application)",
		compose:      labDvgaCompose,
		target:       "http://localhost:5013",
		scope:        "127.0.0.1/32,localhost",
		readyURL:     "http://localhost:5013/graphql",
		upTimeout:    5 * time.Minute,
		readyTimeout: 3 * time.Minute,
	},
	"dvwa": {
		name:         "dvwa",
		display:      "DVWA (Damn Vulnerable Web Application)",
		compose:      labDvwaCompose,
		target:       "http://localhost:8081",
		scope:        "127.0.0.1/32,localhost",
		readyURL:     "http://localhost:8081/login.php",
		upTimeout:    5 * time.Minute,
		readyTimeout: 3 * time.Minute,
		note:         "DVWA first run: log in admin/password, then click 'Create / Reset Database' at /setup.php",
	},
	"webgoat": {
		name:         "webgoat",
		display:      "OWASP WebGoat",
		compose:      labWebGoatCompose,
		target:       "http://localhost:8082/WebGoat",
		scope:        "127.0.0.1/32,localhost",
		readyURL:     "http://localhost:8082/WebGoat/login",
		upTimeout:    6 * time.Minute,
		readyTimeout: 5 * time.Minute,
		note:         "WebGoat is Spring-Boot — slow first boot; most lessons need a registered login + lesson state",
	},
	"bwapp": {
		name:         "bwapp",
		display:      "bWAPP (buggy web application)",
		compose:      labBwappCompose,
		target:       "http://localhost:8084",
		scope:        "127.0.0.1/32,localhost",
		readyURL:     "http://localhost:8084/login.php",
		upTimeout:    5 * time.Minute,
		readyTimeout: 3 * time.Minute,
		note:         "bWAPP first run: visit /install.php once to create the DB, then log in bee/bug",
	},
	"mutillidae": {
		name:         "mutillidae",
		display:      "OWASP Mutillidae II",
		compose:      labMutillidaeCompose,
		target:       "http://localhost:8085",
		scope:        "127.0.0.1/32,localhost",
		readyURL:     "http://localhost:8085/index.php",
		upTimeout:    5 * time.Minute,
		readyTimeout: 3 * time.Minute,
		note:         "Mutillidae first run: visit /set-up-database.php once to initialize the DB",
	},
	"tiredful": {
		name:         "tiredful",
		display:      "Tiredful API (Django REST Framework)",
		compose:      labTiredfulCompose,
		target:       "http://localhost:8000",
		scope:        "127.0.0.1/32,localhost",
		readyURL:     "http://localhost:8000/",
		upTimeout:    5 * time.Minute,
		readyTimeout: 3 * time.Minute,
		note:         "API lives under /api/v1/; grab a token via the app's token flow, then replay other users' resource ids (IDOR)",
	},
	"nodegoat": {
		name:         "nodegoat",
		display:      "OWASP NodeGoat (Express/MongoDB)",
		compose:      labNodeGoatCompose,
		target:       "http://localhost:4000",
		scope:        "127.0.0.1/32,localhost",
		readyURL:     "http://localhost:4000/login",
		upTimeout:    6 * time.Minute,
		readyTimeout: 4 * time.Minute,
		note:         "cookie-session app — register at /signup; headline flaws: IDOR on /allocations/:userId, server-side JS injection on /contributions, open-redirect/SSRF on /learn?url=",
	},
	// NOTE: pixi is intentionally NOT a one-command --lab target. The only
	// working prebuilt image (insecureapps/pixi-app) applies csurf CSRF
	// protection globally, so every API write (login/register/edit) returns
	// "form tampered with" and no reachable route issues a usable CSRF token
	// for the api sub-app — it cannot be exploited by the swarm (or by a human
	// with curl). It stays documented under deploy/lab/pixi as experimental so
	// we don't advertise a target that finds nothing. See deploy/lab/pixi/README.
}

// resolveLabProfile looks up a lab target by name, defaulting to Juice Shop
// when the name is empty. Unknown names produce a helpful error listing the
// available targets.
func resolveLabProfile(name string) (labProfile, error) {
	if name == "" {
		name = "juiceshop"
	}
	p, ok := labProfiles[name]
	if !ok {
		return labProfile{}, fmt.Errorf(
			"unknown --lab-target %q; available targets: %s", name, strings.Join(labTargetNames(), ", "))
	}
	return p, nil
}

// LabTarget is a bundled practice target surfaced in the `run` launcher's picker
// (and anywhere else that needs the list). It is the public, UI-facing view of a
// labProfile so callers don't re-hardcode the set.
type LabTarget struct {
	Name    string // --lab-target value
	Display string // human-facing name
	Note    string // optional one-line heads-up (resources, first-run steps)
}

// labTargetNames returns the registered --lab target names in a stable,
// demo-friendly order (the well-known API/GraphQL labs first, then the newer
// web-app labs), falling back to alphabetical for anything unlisted. Keeping
// one ordering here means the CLI error, the TUI picker, and docs agree.
func labTargetNames() []string {
	order := []string{"juiceshop", "crapi", "vampi", "dvga", "dvwa", "webgoat", "bwapp", "mutillidae", "tiredful", "nodegoat"}
	seen := map[string]bool{}
	var out []string
	for _, n := range order {
		if _, ok := labProfiles[n]; ok {
			out = append(out, n)
			seen[n] = true
		}
	}
	rest := make([]string, 0)
	for n := range labProfiles {
		if !seen[n] {
			rest = append(rest, n)
		}
	}
	sort.Strings(rest)
	return append(out, rest...)
}

// LabTargets returns the bundled targets for the launcher picker, in the stable
// order above. This is the single source of truth — adding a labProfile makes it
// appear in the TUI automatically.
func LabTargets() []LabTarget {
	names := labTargetNames()
	out := make([]LabTarget, 0, len(names))
	for _, n := range names {
		p := labProfiles[n]
		display := p.display
		if display == "" {
			display = n
		}
		out = append(out, LabTarget{Name: n, Display: display, Note: p.note})
	}
	return out
}

// startLab writes the profile's compose file to a temp dir, brings the lab
// up (pulling images on first run), waits for it to pass its readiness
// check, and returns the target + scope to scan plus a teardown func.
//
// This is the "watch it find real vulns on my laptop — free and legal" path:
// no external target, no legal risk, and no API key required if you point
// `--provider ollama` at a local model. Plan reference: D.9.1.
func startLab(profile labProfile, quiet bool) (target, scope string, teardown func(), err error) {
	if _, lookErr := exec.LookPath("docker"); lookErr != nil {
		return "", "", nil, fmt.Errorf(
			"--lab needs Docker, which isn't on your PATH.\n  Install Docker (https://docs.docker.com/get-docker/) and re-run")
	}

	dir, err := os.MkdirTemp("", "pentestswarm-lab-")
	if err != nil {
		return "", "", nil, fmt.Errorf("preparing lab workdir: %w", err)
	}
	composePath := filepath.Join(dir, "docker-compose.yml")
	if err := os.WriteFile(composePath, []byte(profile.compose), 0o644); err != nil {
		_ = os.RemoveAll(dir)
		return "", "", nil, fmt.Errorf("writing lab compose file: %w", err)
	}

	// Stable project name per target (not the random temp-dir basename), so a
	// re-run of the same target reconciles the existing stack instead of
	// standing up a second copy that collides on the fixed host ports, and so
	// teardown reliably finds the stack even if an earlier run was Ctrl-C'd.
	project := labProjectName(profile.name)

	teardown = func() {
		if !quiet {
			fmt.Println("  " + colorDim("[lab] tearing down the practice target…"))
		}
		down := exec.CommandContext(context.Background(), "docker", "compose", "-p", project, "-f", composePath, "down", "-v")
		_ = down.Run()
		_ = os.RemoveAll(dir)
	}

	// Reclaim any prior instance of THIS target first (e.g. a run that was
	// Ctrl-C'd and left containers up). Idempotent and quiet.
	reclaim := exec.CommandContext(context.Background(), "docker", "compose", "-p", project, "-f", composePath, "down", "-v")
	_ = reclaim.Run()

	// Pre-flight the fixed host ports this lab binds. If one is taken by some
	// other process (another lab target, a stray forward, a real service), say
	// so clearly instead of letting Docker emit a cryptic "port is already
	// allocated" from deep in the bring-up.
	if busy := busyLabPorts(profile.compose); len(busy) > 0 {
		_ = os.RemoveAll(dir)
		return "", "", nil, fmt.Errorf(
			"can't start %s — %s already in use on 127.0.0.1.\n"+
				"  Free it, or clear a leftover lab:  docker rm -f $(docker ps -aq --filter name=pentestswarm-lab)\n"+
				"  (see what holds a port with:  lsof -nP -iTCP:%s -sTCP:LISTEN )",
			profile.display, describePorts(busy), busy[0])
	}

	if !quiet {
		msg := "  " + colorCyan("[lab]") + " starting " + colorBold(profile.display) + " at " + colorBold(profile.target) +
			colorDim("  (first run pulls images — give it a minute)")
		fmt.Println(msg)
		if profile.note != "" {
			fmt.Println("  " + colorDim("[lab] "+profile.note))
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), profile.upTimeout)
	defer cancel()
	up := exec.CommandContext(ctx, "docker", "compose", "-p", project, "-f", composePath, "up", "-d")
	// Surface docker's pull progress so a slow first run doesn't look like
	// a hang.
	up.Stdout = os.Stderr
	up.Stderr = os.Stderr
	if runErr := up.Run(); runErr != nil {
		teardown()
		return "", "", nil, fmt.Errorf(
			"bringing up the lab failed: %w\n  Is the Docker daemon running? (docker info)", runErr)
	}

	// Wait for readiness by polling the app from the host — more reliable
	// than the in-container healthcheck across the image-pull + boot window.
	if !quiet {
		fmt.Print("  " + colorDim("[lab] waiting for the target to boot"))
	}
	client := &http.Client{Timeout: 3 * time.Second}
	deadline := time.Now().Add(profile.readyTimeout)
	ready := false
	for time.Now().Before(deadline) {
		req, reqErr := http.NewRequestWithContext(context.Background(), http.MethodGet, profile.readyURL, http.NoBody)
		if reqErr != nil {
			break
		}
		resp, getErr := client.Do(req)
		if getErr == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		if !quiet {
			fmt.Print(colorDim("."))
		}
		time.Sleep(3 * time.Second)
	}
	if !quiet {
		fmt.Println()
	}
	if !ready {
		teardown()
		return "", "", nil, fmt.Errorf("the lab target didn't become ready within %s at %s",
			profile.readyTimeout.Round(time.Minute), profile.target)
	}

	if !quiet {
		fmt.Println("  " + colorGreen("[lab]") + " target is up — pointing the swarm at it.")
		fmt.Println()
	}
	return profile.target, profile.scope, teardown, nil
}

// labProjectName is the stable Docker Compose project name for a lab target,
// e.g. "pentestswarm-lab-crapi". Using a fixed name (rather than the random
// temp-dir basename Compose would otherwise derive) means a second run of the
// same target reconciles the existing stack instead of colliding with it.
func labProjectName(target string) string {
	return "pentestswarm-lab-" + target
}

// labHostPortRE matches a Compose port mapping's HOST port, with or without a
// bind address: `- "127.0.0.1:8025:8025"`, `- "8888:80"`, `- "3000:3000"`.
var labHostPortRE = regexp.MustCompile(`(?m)-\s*"?(?:\d{1,3}(?:\.\d{1,3}){3}:)?(\d{2,5}):\d{2,5}`)

// hostPortsFromCompose extracts the fixed host ports a compose file binds, so
// we can pre-flight them before handing off to Docker.
func hostPortsFromCompose(compose string) []string {
	var ports []string
	seen := map[string]struct{}{}
	for _, m := range labHostPortRE.FindAllStringSubmatch(compose, -1) {
		p := m[1]
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		ports = append(ports, p)
	}
	return ports
}

// busyLabPorts returns the subset of the compose's host ports that are already
// in use on loopback (after this target's own prior stack has been reclaimed).
func busyLabPorts(compose string) []string {
	var busy []string
	for _, p := range hostPortsFromCompose(compose) {
		if n, err := strconv.Atoi(p); err != nil || n <= 0 || n > 65535 {
			continue
		}
		var lc net.ListenConfig
		ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:"+p)
		if err != nil {
			busy = append(busy, p)
			continue
		}
		_ = ln.Close()
	}
	return busy
}

// describePorts renders a port list as "port 8025" or "ports 8025, 8888".
func describePorts(ports []string) string {
	if len(ports) == 1 {
		return "port " + ports[0]
	}
	return "ports " + strings.Join(ports, ", ")
}
