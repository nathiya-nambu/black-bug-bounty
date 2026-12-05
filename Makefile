.PHONY: help verify-phase2 init-env check-env build build-frontend up down ps logs worker-logs migrate migrate-check db-health api-health frontend-health db-backup test lab-up lab-seed lab-down ingest-knowledge

help:
	@echo "Black Bug Bounty AI — Available Make Targets"
	@echo "  make verify-phase2    Run Phase 2 repository and security checks"
	@echo "  make init-env         Generate .env with randomized secrets from .env.example"
	@echo "  make check-env        Verify .env exists and has no leftover CHANGE_ME values"
	@echo "  make build            Build Docker images (backend + worker + frontend)"
	@echo "  make build-frontend   Build only the React + Nginx frontend image"
	@echo "  make up               Start PostgreSQL, Redis, FastAPI, Celery worker, and Frontend"
	@echo "  make down             Stop Docker Compose stack"
	@echo "  make ps               Show running containers and health status"
	@echo "  make logs             Tail all container logs"
	@echo "  make worker-logs      Tail Celery worker logs"
	@echo "  make migrate          Apply all Alembic database migrations"
	@echo "  make migrate-check    Test full downgrade + upgrade migration reversibility"
	@echo "  make db-health        Verify PostgreSQL and Redis connectivity"
	@echo "  make api-health       Verify live FastAPI /health and /health/ready endpoints"
	@echo "  make frontend-health  Verify live Dashboard UI and Nginx /health proxy on port 5173"
	@echo "  make db-backup        Create SHA-256 verified PostgreSQL dump"
	@echo "  make test             Run full pytest suite inside running backend container"
	@echo "  make lab-up           Start isolated OWASP Juice Shop lab (opt-in local private-IP mode)"
	@echo "  make lab-seed         Seed verified OWASP Juice Shop lab program via authenticated API"
	@echo "  make lab-down         Stop Juice Shop lab and restore fail-closed defaults"

verify-phase2:
	@bash scripts/verify_phase2.sh

init-env:
	@bash scripts/init_env.sh

check-env:
	@test -f .env || (echo "ERROR: .env missing. Run: make init-env" && exit 1)
	@! grep -q "CHANGE_ME" .env || (echo "ERROR: Replace all CHANGE_ME placeholders in .env first." && exit 1)
	@echo "OK: .env present and all placeholders replaced."

build: check-env
	docker compose build backend worker frontend

build-frontend: check-env
	docker compose build frontend

up: check-env
	docker compose up -d

down:
	docker compose down

ps:
	docker compose ps

logs:
	docker compose logs -f --tail=100

worker-logs:
	docker compose logs -f --tail=100 worker

migrate: check-env
	docker compose exec backend alembic upgrade head

migrate-check: check-env
	docker compose exec backend alembic downgrade base
	docker compose exec backend alembic upgrade head

db-health: check-env
	docker compose exec backend python -m app.db.healthcheck

api-health:
	@curl -fsS http://127.0.0.1:8000/health | jq .
	@curl -fsS http://127.0.0.1:8000/health/ready | jq .

frontend-health:
	@curl -fsSI http://127.0.0.1:5173/ | head -n 10
	@curl -fsS http://127.0.0.1:5173/health | jq .

db-backup: check-env
	@bash database/backup.sh

test: check-env
	docker compose exec backend pytest -v

lab-up: check-env
	docker compose -f docker-compose.yml -f docker-compose.lab.yml up -d

lab-seed:
	python3 scripts/seed_juice_shop_lab.py

lab-down: check-env
	docker compose -f docker-compose.yml -f docker-compose.lab.yml stop juice-shop
	docker compose -f docker-compose.yml -f docker-compose.lab.yml rm -f juice-shop
	docker compose up -d --force-recreate backend worker

ingest-knowledge: check-env
	docker compose exec backend python -m app.knowledge.cli
