.PHONY: help verify-phase2 check-env up down logs ps test

help:
	@echo "Black Bug Bounty AI — Available Make Targets"
	@echo "  make verify-phase2   Run Phase 2 repository and security checks"
	@echo "  make check-env       Verify .env exists and has no leftover CHANGE_ME values"
	@echo "  make up              Start Docker Compose stack (available from Phase 3)"
	@echo "  make down            Stop Docker Compose stack (available from Phase 3)"
	@echo "  make ps              Show running containers (available from Phase 3)"
	@echo "  make logs            Tail container logs (available from Phase 3)"
	@echo "  make test            Run automated test suite (available from Phase 4)"

verify-phase2:
	@bash scripts/verify_phase2.sh

check-env:
	@test -f .env || (echo "ERROR: .env missing. Run: cp .env.example .env" && exit 1)
	@! grep -q "CHANGE_ME" .env || (echo "ERROR: Replace all CHANGE_ME placeholders in .env first." && exit 1)
	@echo "OK: .env present and all placeholders replaced."

up:
	@test -f docker-compose.yml || (echo "docker-compose.yml will be created in Phase 3." && exit 1)
	docker compose up -d

down:
	@test -f docker-compose.yml || (echo "docker-compose.yml will be created in Phase 3." && exit 1)
	docker compose down

ps:
	@test -f docker-compose.yml || (echo "docker-compose.yml will be created in Phase 3." && exit 1)
	docker compose ps

logs:
	@test -f docker-compose.yml || (echo "docker-compose.yml will be created in Phase 3." && exit 1)
	docker compose logs -f --tail=100

test:
	@test -f docker-compose.yml || (echo "Test runner activates in Phase 4." && exit 1)
	docker compose exec backend pytest -v
