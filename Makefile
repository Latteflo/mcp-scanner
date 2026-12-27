.PHONY: help build scan demo shell up down logs test clean-reports

IMAGE   := mcp-scanner:latest
COMPOSE := docker compose -f docker/docker-compose.yml
FORMAT  ?= html

help:
	@echo "make build                 Build the scanner image"
	@echo "make scan TARGET=<url>     Scan a server; the report goes to reports/ (FORMAT=html)"
	@echo "make demo                  Scan the bundled vulnerable server"
	@echo "make up / down / logs      Dashboard on http://localhost:8080 plus the vulnerable server"
	@echo "make shell                 Open a shell in the scanner image"
	@echo "make test                  Run the tests in Docker"
	@echo "make clean-reports         Delete the generated reports"

build:
	docker build -f docker/Dockerfile -t $(IMAGE) .

scan: build
	@test -n "$(TARGET)" || { echo "Usage: make scan TARGET=http://localhost:3000"; exit 1; }
	docker run --rm --network host -e MCP_TOKEN -v "$(CURDIR)/reports:/app/reports" $(IMAGE) \
		scan --target "$(TARGET)" --format $(FORMAT)

# The demo server is vulnerable on purpose, so exit code 2 (CRITICAL) is a success here.
demo: build
	$(COMPOSE) up -d --build --wait test-server
	$(COMPOSE) run --rm demo; code=$$?; $(COMPOSE) down; test $$code -eq 2

shell: build
	docker run --rm -it --network host --entrypoint bash $(IMAGE)

up:
	$(COMPOSE) up -d --build

down:
	$(COMPOSE) down

logs:
	$(COMPOSE) logs -f --tail=100

test:
	docker build -f docker/Dockerfile --target test -t mcp-scanner-test .
	docker run --rm mcp-scanner-test

clean-reports:
	rm -rf reports/scans/* reports/compliance/* reports/demos/*
