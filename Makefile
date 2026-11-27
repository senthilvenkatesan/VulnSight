up:
	cp -n .env.example .env || true
	docker compose up --build

down:
	docker compose down

logs:
	docker compose logs -f

test:
	pytest -q

frontend:
	cd frontend && npm install && npm run dev
