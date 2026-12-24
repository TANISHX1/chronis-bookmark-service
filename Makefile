.PHONY: up down migrate lint typecheck test synthetic export-schema

up:
	docker compose up --build -d

down:
	docker compose down

migrate:
	alembic upgrade head

lint:
	ruff check app tests

typecheck:
	mypy app

test:
	pytest -v

synthetic:
	python -m app.synthetic.generator --count 50 --seed 42 --with-audio --out ./data/synthetic

export-schema:
	python -m app.schemas.export
